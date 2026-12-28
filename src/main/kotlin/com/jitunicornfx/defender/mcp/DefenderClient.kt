package com.jitunicornfx.defender.mcp

import io.ktor.client.HttpClient
import io.ktor.client.HttpClientConfig
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.engine.okhttp.OkHttpConfig
import io.ktor.client.network.sockets.ConnectTimeoutException
import io.ktor.client.plugins.HttpRequestTimeoutException
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.timeout
import io.ktor.client.request.header
import io.ktor.client.request.prepareRequest
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.URLBuilder
import io.ktor.http.contentType
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonElement
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InterruptedIOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.URI
import java.net.UnknownHostException
import javax.net.ssl.SSLHandshakeException

/** Which upstream API, and so which base URL, token scope and rate limiter, a request goes to. */
enum class Upstream { DEFENDER, GRAPH }

/** Rate-limit pool a Defender request draws from. */
enum class RateBucket { DEFAULT, HUNTING, PACKAGE_URI, LIVE_RESPONSE }

/**
 * A state-changing request failed after it may have reached Defender, so its effect is unknown. Thrown
 * only for that request itself, never for a lookup, a token request or a connection that was not made.
 */
class OutcomeUnknownException(override val cause: IOException) : IOException("The outcome of a state-changing request is unknown.", cause) {
    val timedOut: Boolean get() = cause.isTimeout()
}

/** Whether this failure is a connect, socket or request timeout, directly or as a cause. */
internal fun Throwable.isTimeout(): Boolean = generateSequence(this) { it.cause }.take(8)
    .any { it is HttpRequestTimeoutException || it is ConnectTimeoutException || it is InterruptedIOException }

/** Whether this failure happened before a connection existed, so nothing can have been sent. */
private fun IOException.beforeSending(): Boolean =
    this is ConnectException || this is UnknownHostException || this is NoRouteToHostException || this is SSLHandshakeException

/**
 * HTTP client for the Defender for Endpoint API (and Microsoft Graph for hunting).
 *
 *  - **Fixed destinations**: a request's URL is a configured base URL plus a server-built path, or
 *    (for paging only) an `@odata.nextLink` that [NextLinkPolicy] accepted: https, an allow-listed
 *    Defender host for the cloud, the same resource path. [getAbsolute] re-checks host, scheme, port,
 *    path prefix and length itself. Download links and any other response URL are never fetched.
 *  - **No redirects**: a 3xx could otherwise forward the bearer token to an arbitrary `Location`.
 *  - **Bounded memory**: bodies stream through a byte cap that aborts the transfer.
 *  - **Coroutine pacing**: a [Semaphore] bounds concurrent requests; per-bucket sliding-window
 *    limiters keep calls inside Defender's published quotas, refusing a call that would wait too long;
 *    429s are retried after `Retry-After` (bounded), and a 401 refreshes the token once.
 */
class DefenderClient(
    private val config: Config,
    engine: HttpClientEngine? = null,
    /** Time source for token expiry (default: the wall clock) and, unless [limiterClock] is given, the limiters. */
    clock: (() -> Long)? = null,
    private val sleep: suspend (Long) -> Unit = { delay(it) },
    /** Longest `Retry-After` honoured; a longer one is returned to the caller as the 429 it is. */
    private val maxRetryAfterMillis: Long = 30_000,
    private val maxRetries: Int = 2,
    /** Time source for the rate limiters (default: monotonic). */
    limiterClock: (() -> Long)? = null,
    /** Longest wait for the local rate limiters; beyond it a call fails with [QuotaWaitExceededException]. */
    private val maxQuotaWaitMillis: Long = SlidingWindowRateLimiter.DEFAULT_MAX_WAIT_MILLIS,
    /**
     * The same for a non-idempotent call, which must not run long after a human approved it. This one also
     * covers the wait for a free request slot, which long hunting queries can hold for minutes.
     */
    private val maxActionQuotaWaitMillis: Long = 20_000,
) : AutoCloseable {

    /** Raw HTTP result. [text] is the (possibly truncated) body decoded as UTF-8. */
    data class ApiResponse(
        val status: Int,
        val contentType: String?,
        val text: String,
        val truncated: Boolean = false,
        val limitBytes: Long = 0,
        /** The `Retry-After` header, when it is a non-negative number of seconds. */
        val retryAfterSeconds: Long? = null,
        /** A state change was answered with a 5xx, so it may have taken effect. */
        val outcomeUnknown: Boolean = false,
    ) {
        val ok: Boolean get() = status in 200..299
    }

    private val http: HttpClient = if (engine != null) {
        HttpClient(engine) { configure() }
    } else {
        HttpClient(OkHttp) {
            configure()
            engine { neverReplay() }
        }
    }

    private fun HttpClientConfig<*>.configure() {
        expectSuccess = false
        followRedirects = false
        install(HttpTimeout) {
            requestTimeoutMillis = config.requestTimeoutMillis
            connectTimeoutMillis = 15_000
            socketTimeoutMillis = config.requestTimeoutMillis
        }
    }

    val tokens = EntraTokenProvider(config, http, clock ?: System::currentTimeMillis, sleep = sleep)
    private val concurrency = Semaphore(config.maxConcurrentRequests)
    private val quotaClock = limiterClock ?: clock ?: MONOTONIC_MILLIS
    private val limiters = mapOf(
        RateBucket.DEFAULT to SlidingWindowRateLimiter.defenderDefault(quotaClock, sleep),
        RateBucket.HUNTING to SlidingWindowRateLimiter.advancedHunting(quotaClock, sleep),
        RateBucket.PACKAGE_URI to SlidingWindowRateLimiter(listOf(RateRule(2, 60_000), RateRule(120, 3_600_000)), quotaClock, sleep),
        // Live response: 10 calls per minute per tenant.
        RateBucket.LIVE_RESPONSE to SlidingWindowRateLimiter(listOf(RateRule(10, 60_000)), quotaClock, sleep),
    )

    /** Take a [concurrency] slot, giving up after [maxWaitMillis] when it is set. */
    private suspend fun acquireSlot(maxWaitMillis: Long?) {
        if (maxWaitMillis == null) return concurrency.acquire()
        // A flag, not the block's result: the timeout can fire just after the slot was taken.
        var taken = concurrency.tryAcquire()
        try {
            if (!taken) {
                withTimeoutOrNull(maxWaitMillis) {
                    concurrency.acquire()
                    taken = true
                }
            }
        } catch (e: CancellationException) {
            if (taken) concurrency.release()
            throw e
        }
        if (!taken) throw QuotaWaitExceededException(SLOT_RETRY_MILLIS, "All of this server's request slots are busy with long-running calls.")
    }

    private fun baseUrl(upstream: Upstream) = when (upstream) {
        Upstream.DEFENDER -> config.apiBaseUrl
        Upstream.GRAPH -> config.cloud.graphBaseUrl
    }

    private fun scope(upstream: Upstream) = when (upstream) {
        Upstream.DEFENDER -> config.cloud.scope
        Upstream.GRAPH -> config.cloud.graphScope
    }

    suspend fun get(
        path: String,
        query: List<Pair<String, String>> = emptyList(),
        bucket: RateBucket = RateBucket.DEFAULT,
    ): ApiResponse = request(HttpMethod.Get, path, query, null, bucket, idempotent = true)

    /**
     * Perform one API call.
     *
     * @param path absolute path beginning with `/`, built from validated, [Validators.seg]-encoded parts.
     * @param idempotent whether a transient 5xx or a dropped connection may be retried (true for reads,
     *   including the read-only hunting POST; false for state changes, which are never replayed because
     *   the first attempt may have taken effect). Timeouts are never retried.
     * @throws QuotaWaitExceededException when the local rate limiter has no room soon enough; nothing was sent.
     * @throws OutcomeUnknownException when a non-idempotent request failed after it may have been sent.
     */
    suspend fun request(
        method: HttpMethod,
        path: String,
        query: List<Pair<String, String>> = emptyList(),
        body: JsonElement? = null,
        bucket: RateBucket = RateBucket.DEFAULT,
        idempotent: Boolean = method == HttpMethod.Get,
        upstream: Upstream = Upstream.DEFENDER,
    ): ApiResponse {
        require(path.startsWith("/") && !path.startsWith("//")) { "path must be absolute" }
        return send(method, baseUrl(upstream) + path, query, body, bucket, idempotent, scope(upstream))
    }

    /** The absolute URL a GET of [path] with [query] would request; the first link of a paged listing. */
    fun urlFor(path: String, query: List<Pair<String, String>> = emptyList()): String {
        require(path.startsWith("/") && !path.startsWith("//")) { "path must be absolute" }
        return URLBuilder(config.apiBaseUrl + path).apply { query.forEach { (k, v) -> parameters.append(k, v) } }.buildString()
    }

    /**
     * GET an absolute Defender URL as-is: the first link of a listing or an `@odata.nextLink` that
     * [NextLinkPolicy] accepted. The host is checked again here, so no caller can send the bearer
     * token to a host outside the cloud's Defender hosts.
     */
    suspend fun getAbsolute(link: String): ApiResponse {
        val uri = runCatching { URI(link) }.getOrNull()
        check(
            uri != null && uri.scheme == "https" && uri.rawUserInfo == null && uri.rawFragment == null &&
                (uri.port == -1 || uri.port == 443) && link.length <= NextLinkPolicy.MAX_LINK_LENGTH &&
                link.none { it.isISOControl() || it == ' ' } && uri.rawPath?.startsWith("/api/", ignoreCase = true) == true &&
                uri.host?.lowercase() in NextLinkPolicy.allowedHosts(config),
        ) {
            "Refusing to request a link outside the configured Defender hosts."
        }
        return send(HttpMethod.Get, link, emptyList(), null, RateBucket.DEFAULT, true, config.cloud.scope)
    }

    private suspend fun send(
        method: HttpMethod,
        url: String,
        query: List<Pair<String, String>>,
        body: JsonElement?,
        bucket: RateBucket,
        idempotent: Boolean,
        scope: String,
    ): ApiResponse {
        var attempt = 0
        var refreshedToken = false
        while (true) {
            val started = quotaClock()
            limiters.getValue(bucket).acquire(if (idempotent) maxQuotaWaitMillis else maxActionQuotaWaitMillis)
            val token = tokens.token(scope)
            acquireSlot(if (idempotent) null else maxActionQuotaWaitMillis - (quotaClock() - started))
            val (api, retryAfter) = try {
                try {
                    http.prepareRequest(url) {
                        this.method = method
                        header(HttpHeaders.Authorization, "Bearer $token")
                        header(HttpHeaders.Accept, "application/json")
                        url { query.forEach { (k, v) -> parameters.append(k, v) } }
                        if (bucket == RateBucket.HUNTING) {
                            val huntingTimeout = maxOf(config.requestTimeoutMillis, HUNTING_TIMEOUT_MILLIS)
                            timeout {
                                requestTimeoutMillis = huntingTimeout
                                socketTimeoutMillis = huntingTimeout
                            }
                        }
                        if (body != null) {
                            contentType(ContentType.Application.Json)
                            setBody(JsonCodec.compact.encodeToString(JsonElement.serializer(), body))
                        }
                    }.execute { it.toApiResponse(it.headers[HttpHeaders.RetryAfter]) }
                } finally {
                    concurrency.release()
                }
            } catch (e: IOException) {
                if (!idempotent) throw if (e.beforeSending()) e else OutcomeUnknownException(e)
                if (attempt >= maxRetries || e.isTimeout()) throw e
                attempt++
                sleep(backoffMillis(attempt))
                continue
            }
            when {
                api.status == 401 && !refreshedToken -> {
                    tokens.invalidate(scope, token)
                    refreshedToken = true
                    continue
                }
                api.status == 429 && attempt < maxRetries -> {
                    val wait = retryAfterMillis(retryAfter, attempt)
                    if (wait > maxRetryAfterMillis) return api
                    attempt++
                    sleep(wait)
                    continue
                }
                api.status in TRANSIENT && idempotent && attempt < maxRetries -> {
                    attempt++
                    sleep(backoffMillis(attempt))
                    continue
                }
                api.status in 500..599 && !idempotent -> return api.copy(outcomeUnknown = true)
                else -> return api
            }
        }
    }

    private suspend fun HttpResponse.toApiResponse(retryAfter: String?): Pair<ApiResponse, String?> {
        val limit = config.maxResponseBytes
        val (bytes, truncated) = readCapped(bodyAsChannel(), limit)
        val text = (if (truncated) trimIncompleteUtf8(bytes) else bytes).toString(Charsets.UTF_8)
        return ApiResponse(
            status = status.value,
            contentType = headers[HttpHeaders.ContentType],
            text = text,
            truncated = truncated,
            limitBytes = limit,
            retryAfterSeconds = parseRetryAfter(retryAfter),
        ) to retryAfter
    }

    override fun close() {
        http.close()
    }

    companion object {
        private val TRANSIENT = setOf(502, 503, 504)

        /**
         * OkHttp must never repeat a request by itself: a state change must never run twice. Retries happen only
         * in [send], which knows which calls are idempotent.
         */
        internal fun OkHttpConfig.neverReplay() = config {
            followRedirects(false)
            followSslRedirects(false)
            // Would replay a POST whose response was lost.
            retryOnConnectionFailure(false)
            // Whatever the setting above says, OkHttp also repeats any request answered with 503 and `Retry-After: 0`.
            addNetworkInterceptor { chain ->
                val response = chain.proceed(chain.request())
                if (response.code == 503 && response.header(HttpHeaders.RetryAfter)?.trim()?.toIntOrNull() == 0) {
                    response.newBuilder().removeHeader(HttpHeaders.RetryAfter).build()
                } else {
                    response
                }
            }
        }

        /** `Retry-After` in seconds; null for anything else (the HTTP-date form is not used by Defender). */
        internal fun parseRetryAfter(header: String?): Long? = header?.trim()?.toLongOrNull()?.takeIf { it >= 0 }

        /** The wait [header] asks for, else exponential backoff. */
        internal fun retryAfterMillis(header: String?, attempt: Int): Long {
            val seconds = parseRetryAfter(header) ?: return backoffMillis(attempt + 1)
            // Saturate rather than overflow: a huge Retry-After must stay huge, never wrap to "now".
            return if (seconds > Long.MAX_VALUE / 1000) Long.MAX_VALUE else seconds * 1000
        }

        /** Suggested wait when every request slot stayed busy; how long they will be is not known. */
        private const val SLOT_RETRY_MILLIS = 30_000L

        /** Advanced hunting may run for 200 s server-side; give it room beyond the general timeout. */
        const val HUNTING_TIMEOUT_MILLIS = 210_000L

        internal fun backoffMillis(attempt: Int): Long = 1_000L shl (attempt - 1).coerceIn(0, 5)

        /** Read at most [limit] bytes from [channel]; returns the bytes and whether more remained. */
        internal suspend fun readCapped(channel: ByteReadChannel, limit: Long): Pair<ByteArray, Boolean> {
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(16 * 1024)
            while (true) {
                val read = channel.readAvailable(buffer, 0, buffer.size)
                if (read < 0) break
                if (read == 0) continue
                val remaining = limit - out.size()
                if (read > remaining) {
                    out.write(buffer, 0, remaining.toInt())
                    channel.cancel(null)
                    return out.toByteArray() to true
                }
                out.write(buffer, 0, read)
                if (out.size() >= limit) {
                    val more = channel.readAvailable(buffer, 0, 1) > 0
                    channel.cancel(null)
                    return out.toByteArray() to more
                }
            }
            return out.toByteArray() to false
        }

        /** Drop a trailing incomplete UTF-8 sequence left where the byte cap split a character. */
        internal fun trimIncompleteUtf8(bytes: ByteArray): ByteArray {
            if (bytes.isEmpty()) return bytes
            var lead = bytes.size - 1
            while (lead >= 0 && (bytes[lead].toInt() and 0xC0) == 0x80) {
                if (bytes.size - lead > 4) return bytes
                lead--
            }
            if (lead < 0) return bytes
            val b = bytes[lead].toInt() and 0xFF
            val expected = when {
                b and 0x80 == 0x00 -> 1
                b and 0xE0 == 0xC0 -> 2
                b and 0xF0 == 0xE0 -> 3
                b and 0xF8 == 0xF0 -> 4
                else -> return bytes
            }
            return if (lead + expected > bytes.size) bytes.copyOf(lead) else bytes
        }
    }
}
