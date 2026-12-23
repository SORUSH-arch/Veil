package dev.veil.android.vpn

import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.URI
import java.net.URLEncoder
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Foxhole-compatible Cloudflare Worker Bridge over WebSocket (`wss://<worker>/<key>/<host>:<port>`).
 */
object BridgeWebSocketTunnel {
    private val keyRegex = Regex("^[A-Za-z0-9_-]{8,128}$")
    private const val ACK_WINDOW = 262_144L

    fun parseBridgeUrl(raw: String?): String? {
        val text = raw?.trim().orEmpty()
        if (text.isEmpty() || text.length > 300) return null
        val uri = runCatching { URI(text) }.getOrNull() ?: return null
        if (!uri.scheme.equals("https", true) || uri.host.isNullOrBlank()) return null
        if (!uri.userInfo.isNullOrEmpty() || !uri.query.isNullOrEmpty() || !uri.fragment.isNullOrEmpty()) return null
        val key = uri.path.trim('/')
        if (key.contains('/') || !keyRegex.matches(key)) return null
        val hostPort = if (uri.port > 0 && uri.port != 443) "${uri.host.lowercase()}:${uri.port}" else uri.host.lowercase()
        return "https://$hostPort/$key"
    }

    fun buildWsUrl(bridgeUrl: String, targetHost: String, targetPort: Int): String {
        val norm = parseBridgeUrl(bridgeUrl) ?: throw IllegalArgumentException("Invalid bridge URL")
        val wsBase = "wss://" + norm.removePrefix("https://")
        val hostFmt = if (targetHost.contains(':') && !targetHost.startsWith("[")) "[$targetHost]" else targetHost
        val dest = URLEncoder.encode("$hostFmt:$targetPort", "UTF-8")
        return "$wsBase/$dest"
    }

    fun generateWorkerJs(): Pair<String, String> {
        val keyBytes = ByteArray(24).also { SecureRandom().nextBytes(it) }
        val key = Base64.getUrlEncoder().withoutPadding().encodeToString(keyBytes)
        val script = """
// Veil / Foxhole-compatible Cloudflare Worker Bridge
import { connect } from "cloudflare:sockets";
const KEY = "$key";
const VERSION = "veil-bridge-1";
const WINDOW = 524288;
const ALLOWED_PORTS = new Set([80, 443, 3478, 8080, 8443]);
function isAllowed(host, port) {
  return host && host.length <= 253 && (ALLOWED_PORTS.has(port) || (port >= 1024 && port <= 65535)) && /^[a-z0-9._:\[\]-]+$/i.test(host);
}
export default {
  async fetch(request) {
    const parts = new URL(request.url).pathname.split("/").filter(Boolean);
    if (parts.length < 1 || parts[0] !== KEY || parts.length > 2) return new Response("Not found", { status: 404 });
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") return new Response(`veil bridge ${'$'}{VERSION}\n`);
    const match = /^(.+):(\d{1,5})$/.exec(decodeURIComponent(parts[1] || ""));
    if (!match || !isAllowed(match[1], Number(match[2]))) return new Response("Forbidden", { status: 403 });
    let upstream;
    try { upstream = connect({ hostname: match[1], port: Number(match[2]) }); await upstream.opened; }
    catch { return new Response("Unreachable", { status: 502 }); }
    const [client, server] = Object.values(new WebSocketPair());
    server.binaryType = "arraybuffer"; server.accept();
    const writer = upstream.writable.getWriter();
    let given = 0, taken = 0, wake = null, closed = false;
    const end = (c = 1000) => { if (closed) return; closed = true; wake?.(); writer.close().catch(()=>{}); upstream.close().catch(()=>{}); try { server.close(c); } catch {} };
    let chain = Promise.resolve();
    server.addEventListener("message", ({ data }) => {
      if (typeof data === "string") { const n = Number(data); if (n > taken && n <= given) taken = n; if (wake && given - taken < WINDOW) { wake(); wake = null; } return; }
      const b = new Uint8Array(data); chain = chain.then(() => writer.write(b)).catch(() => end(1011));
    });
    server.addEventListener("close", () => end());
    server.addEventListener("error", () => end(1011));
    (async () => {
      const r = upstream.readable.getReader();
      try { while (!closed) { while (given - taken >= WINDOW && !closed) await new Promise((res) => { wake = res; }); if (closed) break; const { value, done } = await r.read(); if (done) break; if (value?.byteLength) { server.send(value); given += value.byteLength; } } }
      catch {} finally { end(); }
    })();
    return new Response(null, { status: 101, webSocket: client });
  }
};
        """.trimIndent()
        return key to script
    }

    fun testBridge(bridgeUrl: String, client: OkHttpClient = defaultClient()): Pair<Boolean, String> {
        val norm = parseBridgeUrl(bridgeUrl)
            ?: return false to "Invalid bridge URL (expected https://<worker>.workers.dev/<key>)"
        return runCatching {
            val req = Request.Builder().url(norm).get().build()
            client.newCall(req).execute().use { resp ->
                when (resp.code) {
                    200 -> true to "Reachable (${resp.body?.string()?.trim()?.lines()?.firstOrNull()?.take(48) ?: "OK"})"
                    404 -> false to "Bridge key rejected (HTTP 404)"
                    else -> false to "Bridge returned HTTP ${resp.code}"
                }
            }
        }.getOrElse { err -> false to "Bridge unreachable: ${err.message}" }
    }

    fun openRawStream(
        bridgeUrl: String,
        targetHost: String,
        targetPort: Int,
        client: OkHttpClient = defaultClient(),
        timeoutMs: Long = 10_000L
    ): BridgeSocketStreams {
        val wsUrl = buildWsUrl(bridgeUrl, targetHost, targetPort)
        val openLatch = CountDownLatch(1)
        val queue = LinkedBlockingQueue<ByteArray>()
        val closed = AtomicBoolean(false)
        val received = AtomicLong(0L)
        val acked = AtomicLong(0L)
        var openError: Throwable? = null
        lateinit var wsRef: WebSocket

        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                openLatch.countDown()
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                val arr = bytes.toByteArray()
                if (arr.isNotEmpty()) {
                    queue.offer(arr)
                    val total = received.addAndGet(arr.size.toLong())
                    val prevAck = acked.get()
                    if (total - prevAck >= ACK_WINDOW && acked.compareAndSet(prevAck, total)) {
                        webSocket.send(total.toString())
                    }
                }
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                closed.set(true)
                queue.offer(ByteArray(0))
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                closed.set(true)
                queue.offer(ByteArray(0))
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                openError = t
                closed.set(true)
                queue.offer(ByteArray(0))
                openLatch.countDown()
            }
        }

        wsRef = client.newWebSocket(Request.Builder().url(wsUrl).build(), listener)
        if (!openLatch.await(timeoutMs, TimeUnit.MILLISECONDS) || openError != null || closed.get()) {
            wsRef.cancel()
            throw IOException("Cloudflare Bridge WebSocket failed: ${openError?.message ?: "timeout"}")
        }
        return BridgeSocketStreams(wsRef, queue, closed)
    }

    class BridgeSocketStreams(
        private val ws: WebSocket,
        private val queue: LinkedBlockingQueue<ByteArray>,
        private val closed: AtomicBoolean
    ) : AutoCloseable {
        private var currentChunk: ByteArray = ByteArray(0)
        private var currentOff: Int = 0

        val input: InputStream = object : InputStream() {
            override fun read(): Int {
                val single = ByteArray(1)
                val n = read(single, 0, 1)
                return if (n == -1) -1 else (single[0].toInt() and 0xFF)
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (len == 0) return 0
                while (currentOff >= currentChunk.size) {
                    if (closed.get() && queue.isEmpty()) return -1
                    val next = try {
                        queue.take()
                    } catch (_: InterruptedException) {
                        return -1
                    }
                    if (next.isEmpty() && closed.get()) return -1
                    currentChunk = next
                    currentOff = 0
                }
                val take = minOf(len, currentChunk.size - currentOff)
                System.arraycopy(currentChunk, currentOff, b, off, take)
                currentOff += take
                return take
            }
        }

        val output: OutputStream = object : OutputStream() {
            override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
            override fun write(b: ByteArray, off: Int, len: Int) {
                if (closed.get()) throw IOException("Bridge closed")
                if (len > 0) {
                    ws.send(b.toByteString(off, len))
                }
            }
        }

        override fun close() {
            closed.set(true)
            queue.offer(ByteArray(0))
            runCatching { ws.close(1000, "done") }
        }
    }

    private fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .pingInterval(30, TimeUnit.SECONDS)
        .build()
}
