package com.jitunicornfx.defender.mcp

import com.jitunicornfx.defender.mcp.DefenderClient.Companion.neverReplay
import com.jitunicornfx.defender.mcp.testutil.Canned
import com.jitunicornfx.defender.mcp.testutil.FakeDefender
import com.jitunicornfx.defender.mcp.testutil.FixedApprover
import com.jitunicornfx.defender.mcp.testutil.ToolHarness
import com.jitunicornfx.defender.mcp.testutil.failed
import com.jitunicornfx.defender.mcp.testutil.testConfig
import com.jitunicornfx.defender.mcp.testutil.text
import com.jitunicornfx.defender.mcp.tools.CustomIndicatorTools
import com.jitunicornfx.defender.mcp.tools.FileCollectionTools
import com.jitunicornfx.defender.mcp.tools.MachineTools
import com.jitunicornfx.defender.mcp.tools.ResponseTools
import com.sun.net.httpserver.HttpServer
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.withClue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.ktor.client.HttpClient
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.seconds
import kotlin.time.measureTime

/** Regressions found when the 0.4.0 review fixes were themselves reviewed. */
class ReviewRegressionSpec : FunSpec({
    val id = "a".repeat(40)

    context("KqlGuard") {
        test("ordinary hunting operators and plugins are accepted") {
            listOf(
                "DeviceProcessEvents | where FileName in~ (\"powershell.exe\", \"pwsh.exe\")",
                "DeviceProcessEvents | where FileName !in~ (\"a.exe\") and DeviceName in~(\"b\") and X in (1, 2)",
                "DeviceInfo | extend T = gettype(x) | getschema | where ColumnType == typeof(string)",
                "DeviceNetworkEvents | evaluate hint.distribution=per_node ipv4_lookup(ranges, RemoteIP, network)",
                "DeviceEvents | evaluate bag_unpack(AdditionalFields)",
                "DeviceEvents | extend p = parse_json(AdditionalFields)\n| evaluate\n  pivot(ActionType, count(), DeviceName) // it's a pivot",
                "DeviceFileEvents | where SHA1 != \"\" | invoke FileProfile(\"SHA1\", 1000) | where GlobalPrevalence < 100",
                "let ips = dynamic([\"1.2.3.4\"]);\nDeviceNetworkEvents | where Timestamp > ago(7d) and RemoteIP in (ips) and RemoteUrl !endswith '.example'",
                "DeviceProcessEvents | where ProcessCommandLine matches regex @\"(?i)-e(nc)?\\s+[A-Za-z0-9+/=]{20,}\" | summarize n=count() by bin(Timestamp, 1h)",
                "DeviceProcessEvents | where FolderPath startswith @\"C:\\Users\\\" and ProcessCommandLine has_any ('evaluate', \"it's\", \"a~~~b\")",
                "DeviceLogonEvents | join kind=leftanti (DeviceInfo | where OSPlatform =~ \"Windows11\") on DeviceId | top 10 by Timestamp desc",
                "EmailEvents | mv-expand t = split(Subject, ' ') to typeof(string) | where toint(t) !between (1 .. 5) | project-away t",
                "DeviceTvmSoftwareVulnerabilities | make-series n=count() default=0 on Timestamp from ago(1d) to now() step 1h by CveId | render timechart",
            ).forEach { withClue(it) { shouldNotThrowAny { KqlGuard.validate(it) } } }
        }

        test("in~ does not open a way past a multi-line literal") {
            val query = "T | where a in~~~~x~~~ (1) | union (externaldata(a:string)[@\"https://evil.example\"])"
            shouldThrow<IllegalArgumentException> { KqlGuard.validate(query) }
        }

        test("the external_data alias, raw-literal tricks and unknown plugins are refused") {
            val external = "union (externaldata(x:string)[@\"https://evil.example/\"])"
            listOf(
                "external_data(x:string)[@\"https://evil.example/\"] with(format='txt')",
                "print a=int64('), b=toscalar(cluster('evil').database('d').T | count), c=int64(')",
                "print a=int32('), b=toscalar(cluster('evil').database('d').T | count), c=int32(')",
                "print a=uuid('), b=toscalar(cluster('evil').database('d').T | count), c=uuid(')",
                "print a=typeof('), b=toscalar(cluster('evil').database('d').T | count), c=typeof(')",
                "print a=int64(//) | $external",
                "evaluate infer_storage_schema(dynamic({'StorageContainers':['https://evil.example/c']}))",
                "evaluate execute_query('https://evil.example', 'T')",
                "evaluate dax_request('x')",
                "T | evaluate hint.distribution=single some_future_plugin('https://evil.example')",
                "T | evaluate python(typeof(*), 'x')",
                "T | evaluate hint.distribution='single' some_future_plugin('https://evil.example')",
                "T | evaluate ['some_future_plugin']('https://evil.example')",
            ).forEach { withClue(it) { shouldThrow<IllegalArgumentException> { KqlGuard.validate(it) } } }
        }

        test("a comment full of quotes is checked quickly") {
            val query = "DeviceInfo // " + "'".repeat(19_000)
            (measureTime { KqlGuard.validate(query) } < 1.seconds) shouldBe true
        }
    }

    test("macOS data-volume paths and more browser profiles are refused") {
        listOf(
            "/System/Volumes/Data/private/etc/master.passwd", "/System/Volumes/Data/private/var/db/dslocal/nodes/x",
            "/System/Volumes/Data/Users/a/Library/Keychains/login.keychain-db", "/var/root/x", "/private/var/root/.bash_history",
        ).forEach {
            withClue(it) { shouldThrow<IllegalArgumentException> { FileCollectionTools.validatePath(it, FileCollectionTools.PathStyle.POSIX) } }
        }
        listOf(
            "C:\\Users\\a\\AppData\\Local\\Google\\Chrome Beta\\User Data\\Default\\Login Data",
            "C:\\Users\\a\\AppData\\Local\\Microsoft\\Edge Dev\\User Data\\Default\\Login Data",
            "C:\\Users\\a\\AppData\\Local\\Vivaldi\\User Data\\Default\\Login Data",
            "C:\\Users\\a\\AppData\\Roaming\\Opera Software\\Opera Stable\\Login Data",
        ).forEach {
            withClue(it) { shouldThrow<IllegalArgumentException> { FileCollectionTools.validatePath(it, FileCollectionTools.PathStyle.WINDOWS) } }
        }
        FileCollectionTools.validatePath("/System/Volumes/Data/tmp/sample", FileCollectionTools.PathStyle.POSIX)
    }

    test("a state change gives up when no request slot frees up in time, and is not sent") {
        val release = CountDownLatch(1)
        val busy = CountDownLatch(1)
        val fake = FakeDefender(api = { req ->
            if (req.method == HttpMethod.Get) {
                busy.countDown()
                release.await(20, TimeUnit.SECONDS)
            }
            Canned(body = "{}")
        })
        val client = DefenderClient(testConfig().copy(maxConcurrentRequests = 1), engine = fake.engine, maxActionQuotaWaitMillis = 300)
        coroutineScope {
            val slow = async(Dispatchers.IO) { client.get("/api/machines") }
            busy.await(10, TimeUnit.SECONDS) shouldBe true
            val refused = shouldThrow<QuotaWaitExceededException> { client.request(HttpMethod.Post, "/api/machines/$id/isolate") }
            refused.message shouldContain "NOT sent"
            release.countDown()
            slow.await().ok shouldBe true
            // The refused call left no slot behind.
            client.request(HttpMethod.Post, "/api/machines/$id/isolate").ok shouldBe true
        }
        fake.apiRequests.count { it.request.method == HttpMethod.Post } shouldBe 1
    }

    test("a state change answered with 503 and Retry-After: 0 is sent once, with the real HTTP engine") {
        val posts = AtomicInteger()
        val server = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
        server.createContext("/") { exchange ->
            posts.incrementAndGet()
            exchange.requestBody.readBytes()
            exchange.responseHeaders.add("Retry-After", "0")
            exchange.sendResponseHeaders(503, -1)
            exchange.close()
        }
        server.start()
        try {
            HttpClient(OkHttp) { engine { neverReplay() } }.use { http ->
                val response = http.post("http://127.0.0.1:${server.address.port}/isolate") { setBody("{}") }
                response.status.value shouldBe 503
            }
            posts.get() shouldBe 1
        } finally {
            server.stop(0)
        }
    }

    test("a stage that vanished may be downloaded again in the same process") {
        installAttempts += "99.0.1"
        try {
            stagedLost("99.0.1")
            ("99.0.1" in installAttempts) shouldBe false
        } finally {
            installAttempts -= "99.0.1"
            UpdateStatus.reset()
        }
    }

    context("an approved action that never reaches Defender") {
        fun harness(afterApproval: () -> Canned): ToolHarness {
            val approver = FixedApprover()
            val config = testConfig(access = AccessLevel.DESTRUCTIVE).copy(protectedTags = setOf("tier0"))
            val fake = FakeDefender(api = { req ->
                when {
                    req.method != HttpMethod.Get -> Canned(HttpStatusCode.Created, """{"id":"x"}""")
                    approver.asked > 0 -> afterApproval()
                    req.url.encodedPath.contains("indicators") -> Canned(body = """{"value":[]}""")
                    else -> Canned(body = """{"id":"$id","computerDnsName":"pc","osPlatform":"Windows11","machineTags":[]}""")
                }
            })
            return ToolHarness(config = config, fake = fake, approver = approver)
        }
        fun ToolHarness.writes() = fake.apiRequests.filter { it.request.method != HttpMethod.Get }
        val isolate = arrayOf<Pair<String, Any?>>("machine_id" to id, "comment" to "Alert 1234 follow-up", "isolation_type" to "Full")

        test("is audited and gives its budget back when the re-check loses its connection") {
            val calls: List<Pair<String, suspend ToolHarness.() -> io.modelcontextprotocol.kotlin.sdk.types.CallToolResult>> = listOf(
                "isolate" to { call(ResponseTools.isolateMachine, *isolate) },
                "update" to { call(MachineTools.updateMachine, "machine_id" to id, "machine_tags" to listOf("x")) },
                "indicator" to {
                    call(
                        CustomIndicatorTools.submitIndicator,
                        "indicator_value" to "evil.example", "indicator_type" to "DomainName", "action" to "Block", "title" to "t",
                        "description" to "Alert 1234 follow-up", "expiration_time" to Instant.now().plus(5, ChronoUnit.DAYS).toString(),
                    )
                },
            )
            calls.forEach { (name, call) ->
                withClue(name) {
                    val h = harness { throw IOException("reset") }
                    val r = h.call()
                    r.failed shouldBe true
                    r.text().lowercase() shouldContain "re-checked"
                    h.writes().shouldBeEmpty()
                    h.audit.lines.last() shouldContain "refused_recheck_failed"
                    h.gate.budgetUsed shouldBe 0
                    h.gate.containmentUsed shouldBe 0
                }
            }
        }

        test("does not use up the containment budget, so real containment stays possible") {
            val h = harness { Canned(body = """{"id":"$id","machineTags":["tier0"]}""") }
            repeat(Config.DEFAULT_MAX_CONTAINMENTS_PER_HOUR + 1) {
                h.approver.asked = 0
                h.call(ResponseTools.isolateMachine, *isolate).text() shouldContain "protected tag"
            }
            h.gate.containmentUsed shouldBe 0
            h.writes().shouldBeEmpty()
        }

        test("still counts when it was sent, even if the answer was an error or never came") {
            listOf<() -> Canned>({ Canned(HttpStatusCode.BadRequest, "{}") }, { throw IOException("reset") }).forEach { answer ->
                val fake = FakeDefender(api = { req ->
                    if (req.method == HttpMethod.Get) Canned(body = """{"id":"$id","machineTags":[]}""") else answer()
                })
                val h = ToolHarness(config = testConfig(access = AccessLevel.DESTRUCTIVE), fake = fake)
                h.call(ResponseTools.isolateMachine, *isolate).failed shouldBe true
                h.gate.budgetUsed shouldBe 1
                h.gate.containmentUsed shouldBe 1
            }
        }
    }
})
