package com.jitunicornfx.defender.mcp

import io.modelcontextprotocol.kotlin.sdk.server.RegisteredTool
import io.modelcontextprotocol.kotlin.sdk.server.Server
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Caps how many MCP [Server]s the `--http` transport keeps alive, closing the least recently used when
 * a new one would pass [maxLive].
 *
 * Both HTTP transports build a Server for every session: Streamable HTTP for every POST that carries
 * no `Mcp-Session-Id`, the legacy transport for every event stream. Most clients exit without sending
 * DELETE, and the SDK expires their Streamable HTTP sessions only after [HTTP_SESSION_IDLE_TIMEOUT], so
 * a burst of reconnects can pile Servers up well before that.
 *
 * A limit that refused new sessions would let those abandoned ones lock clients out until they expire.
 * Closing one instead bounds memory and keeps the server open to new clients. Closing a Server closes
 * its session and the SDK forgets its id, so a client that does come back with it gets 404, which the
 * Streamable HTTP specification answers by initializing again; a legacy client sees its event stream end.
 *
 * A Server whose session ends (a DELETE, the idle timeout, or a legacy stream whose client disconnects)
 * leaves the count at once. Everything else stays counted until it is evicted, which is the bound this
 * class exists to keep: a client that never finished initializing, or a legacy peer that vanished
 * without closing its connection.
 *
 * "Used" means a tool call: that is what a client in the middle of its work does. A Server with a call
 * in flight, which includes one waiting for a human's approval, is evicted only when every other one is
 * busy too.
 *
 * A Server whose session never initialized is evicted before any that did. The SDK builds one for
 * every sessionless POST before it reads the body, so a probe or a buggy client posting anything but
 * `initialize` gets a Server too, answered 400 and never registered; counted like a live session, each
 * one past the cap closed the oldest real client. Among the uninitialized, the oldest goes first — a
 * real client is uninitialized only for its handshake — and the newcomer itself is never its own victim.
 */
internal class ServerGovernor(
    val maxLive: Int,
    /** Where evicted Servers are closed: the runtime's own scope, cancelled at shutdown. */
    private val scope: CoroutineScope,
) {
    init {
        require(maxLive >= 1) { "maxLive must be at least 1" }
    }

    /** Ordered by last use (creation, the end of the handshake, a tool call), least recent first. Guarded by itself. */
    private val live = LinkedHashSet<Server>()

    /** The members of [live] whose session has finished initializing. Guarded by [live]. */
    private val initialized = HashSet<Server>()

    /** Tool calls running per Server; absent when none. Guarded by [live]. */
    private val inFlight = HashMap<Server, Int>()

    /** How many Servers are currently counted against [maxLive]. */
    val liveCount: Int get() = synchronized(live) { live.size }

    /** Count [server] against the cap, closing the least recently used ones if it is now passed; returns [server]. */
    fun admit(server: Server): Server {
        trackToolCalls(server)
        server.onClose { release(server) }
        // Each Server here has exactly one session. Ending it (DELETE, a closed legacy stream) does not
        // close the Server, so watch the session too.
        val watching = AtomicBoolean(false)
        server.onConnect {
            if (watching.compareAndSet(false, true)) {
                server.sessions.values.forEach { session ->
                    session.onClose { release(server) }
                    // onInitialized chains onto any earlier handler (the update notifier's), it does not replace it.
                    session.onInitialized { markInitialized(server) }
                }
            }
        }
        val evicted = synchronized(live) {
            live += server
            buildList {
                while (live.size > maxLive) {
                    // live.first() is never the newcomer here: live holds at least two when over a cap of one or more.
                    val victim = live.firstOrNull { it !in initialized && it !== server }
                        ?: live.firstOrNull { it !== server && it !in inFlight }
                        ?: live.first()
                    forget(victim)
                    add(victim)
                }
            }
        }
        // Released above rather than by its onClose: Server.close() stops at the first session that
        // fails to close, before its own onClose callbacks run.
        evicted.forEach { oldest -> scope.launch { runCatching { oldest.close() } } }
        return server
    }

    /** Replace every tool of [server], which has no session yet, with one that records when it is used. */
    private fun trackToolCalls(server: Server) {
        val tools = server.tools.values.toList()
        server.removeTools(tools.map { it.tool.name })
        server.addTools(
            tools.map { registered ->
                RegisteredTool(registered.tool) { request ->
                    callStarted(server)
                    try {
                        registered.handler(this, request)
                    } finally {
                        callEnded(server)
                    }
                }
            },
        )
    }

    private fun callStarted(server: Server) = synchronized(live) {
        if (server in live) {
            inFlight[server] = (inFlight[server] ?: 0) + 1
            touch(server)
        }
    }

    private fun callEnded(server: Server) = synchronized(live) {
        inFlight.computeIfPresent(server) { _, calls -> (calls - 1).takeIf { it > 0 } }
        touch(server)
    }

    /** Move [server] to the most recently used end, if it is still counted. Call with [live] held. */
    private fun touch(server: Server) {
        if (live.remove(server)) live += server
    }

    private fun markInitialized(server: Server) = synchronized(live) {
        if (server in live) {
            initialized += server
            touch(server)
        }
    }

    private fun release(server: Server) = synchronized(live) { forget(server) }

    /** Call with [live] held. */
    private fun forget(server: Server) {
        live.remove(server)
        initialized.remove(server)
        inFlight.remove(server)
    }
}
