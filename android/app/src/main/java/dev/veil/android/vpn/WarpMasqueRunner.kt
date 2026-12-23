package dev.veil.android.vpn

import android.content.Context
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

data class StartedWarp(
    val port: Int,
    val transportLabel: String
)

/**
 * Runs MIT-licensed `Diniboy1123/usque` v5.0.0 (`libusque.so`) on Android for Unlimited Free
 * Cloudflare WARP MASQUE (zero login, post-quantum TLS, HTTP/3 QUIC + HTTP/2 TCP fallback).
 *
 * Uses a tiny ephemeral loopback HTTP CONNECT relay during one-time registration so Go's
 * pure-DNS resolver never fails on Android's missing `/etc/resolv.conf` (and can even register
 * through an optional Cloudflare Bridge if `api.cloudflareclient.com` is blocked).
 */
class WarpMasqueRunner(
    private val context: Context,
    private val configFile: File = File(context.filesDir, "veil_warp_config.json")
) {
    private val lock = Any()
    @Volatile
    private var proc: Process? = null
    @Volatile
    private var tempRuntimeConfig: File? = null
    private val recentLogs = CopyOnWriteArrayList<String>()

    private fun binaryFile(): File = File(context.applicationInfo.nativeLibraryDir, "libusque.so")

    private fun readValidConfig(): JsonObject? {
        if (!configFile.isFile) return null
        val obj = runCatching {
            Json.parseToJsonElement(configFile.readText(Charsets.UTF_8)).jsonObject
        }.getOrNull() ?: return null
        val priv = obj["private_key"]?.jsonPrimitive?.content.orEmpty()
        val pub = obj["endpoint_pub_key"]?.jsonPrimitive?.content.orEmpty()
        val ep4 = obj["endpoint_v4"]?.jsonPrimitive?.content.orEmpty()
        val epH2 = obj["endpoint_h2_v4"]?.jsonPrimitive?.content.orEmpty()
        return if (priv.isNotBlank() && pub.isNotBlank() && (ep4.isNotBlank() || epH2.isNotBlank())) {
            obj
        } else null
    }

    fun ensureRegistered(bridgeUrl: String? = null, timeoutSec: Long = 25L): JsonObject {
        readValidConfig()?.let { return it }

        val bin = binaryFile()
        if (!bin.isFile) {
            throw IOException(
                "Unlimited WARP engine (libusque.so) is not bundled for this device ABI. " +
                    "Switch to Firefox VPN or reinstall the arm64 APK."
            )
        }
        configFile.parentFile?.mkdirs()

        // Start temporary loopback CONNECT relay so Go's http.Client resolves api.cloudflareclient.com
        // using Android's real DNS (and optional Bridge) instead of failing on missing /etc/resolv.conf.
        val relay = EphemeralConnectRelay(bridgeUrl)
        val relayPort = relay.start()
        try {
            val pb = ProcessBuilder(
                bin.absolutePath,
                "-c", configFile.absolutePath,
                "register", "-a", "-n", "Veil-Android"
            )
            pb.redirectErrorStream(true)
            pb.environment()["HTTPS_PROXY"] = "http://127.0.0.1:$relayPort"
            pb.environment()["HTTP_PROXY"] = "http://127.0.0.1:$relayPort"
            val p = pb.start()
            val outLines = mutableListOf<String>()
            val reader = Thread({
                runCatching {
                    p.inputStream.bufferedReader().forEachLine { line ->
                        val t = line.trim()
                        if (t.isNotEmpty() && outLines.size < 40) outLines.add(t.take(200))
                    }
                }
            }, "VeilUsqueRegDrain").apply { isDaemon = true; start() }

            val finished = p.waitFor(timeoutSec, TimeUnit.SECONDS)
            if (!finished) {
                p.destroyForcibly()
                throw IOException("Timed out registering anonymous Cloudflare WARP device (${timeoutSec}s).")
            }
            reader.join(500L)
            if (p.exitValue() != 0) {
                val tail = outLines.lastOrNull() ?: "exit ${p.exitValue()}"
                throw IOException("Cloudflare WARP registration failed: $tail")
            }
            setOwnerOnly(configFile)
            return readValidConfig()
                ?: throw IOException("WARP registration finished without a valid config.")
        } finally {
            relay.stop()
        }
    }

    fun startSocks(
        forceHttp2: Boolean = false,
        customEndpoint: String = "",
        bridgeUrl: String? = null,
        startupTimeoutMs: Long = 5_000L
    ): StartedWarp {
        synchronized(lock) {
            stop()
            val cfg = ensureRegistered(bridgeUrl = bridgeUrl)
            val bin = binaryFile()
            val (effectiveCfg, customPort) = prepareRuntimeConfig(cfg, customEndpoint)
            val freePort = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }

            val cmd = mutableListOf(
                bin.absolutePath,
                "-c", effectiveCfg.absolutePath,
                "socks",
                "-b", "127.0.0.1",
                "-p", freePort.toString(),
                "--always-reconnect",
                "-d", "1.1.1.1",
                "-d", "1.0.0.1"
            )
            if (forceHttp2) cmd.add("--http2")
            if (customPort != null) {
                cmd.add("-P")
                cmd.add(customPort.toString())
            }

            recentLogs.clear()
            val pb = ProcessBuilder(cmd)
            pb.redirectErrorStream(true)
            val p = pb.start()
            proc = p

            Thread({
                runCatching {
                    p.inputStream.bufferedReader().forEachLine { line ->
                        val t = line.trim()
                        if (t.isNotEmpty()) {
                            recentLogs.add(t.take(240))
                            while (recentLogs.size > 25) recentLogs.removeAt(0)
                        }
                    }
                }
            }, "VeilUsqueSocksDrain").apply { isDaemon = true; start() }

            val deadline = System.currentTimeMillis() + startupTimeoutMs
            var ready = false
            while (System.currentTimeMillis() < deadline) {
                if (!p.isAlive) break
                val ok = runCatching {
                    Socket().use { s ->
                        s.connect(InetSocketAddress("127.0.0.1", freePort), 250)
                        true
                    }
                }.getOrDefault(false)
                if (ok) {
                    ready = true
                    break
                }
                Thread.sleep(100L)
            }

            if (!ready) {
                val tail = recentLogs.takeLast(3).joinToString(" | ")
                stop()
                throw IOException(
                    "WARP MASQUE proxy failed to start on 127.0.0.1:$freePort" +
                        if (tail.isNotBlank()) " ($tail)" else ""
                )
            }

            return StartedWarp(
                port = freePort,
                transportLabel = if (forceHttp2) "HTTP/2 TCP" else "HTTP/3 QUIC"
            )
        }
    }

    fun stop() {
        synchronized(lock) {
            val p = proc
            proc = null
            if (p != null) {
                runCatching { p.destroy() }
                val exited = runCatching { p.waitFor(1500L, TimeUnit.MILLISECONDS) }.getOrDefault(false)
                if (!exited) {
                    runCatching { p.destroyForcibly() }
                }
            }
            tempRuntimeConfig?.let { runCatching { it.delete() } }
            tempRuntimeConfig = null
        }
    }

    private fun prepareRuntimeConfig(cfg: JsonObject, customEndpoint: String): Pair<File, Int?> {
        val cleaned = customEndpoint.trim()
        if (cleaned.isEmpty()) return configFile to null
        val (host, port) = parseCustomEndpoint(cleaned)
        val patched = cfg.toMutableMap()
        if (host.contains(':')) {
            patched["endpoint_v6"] = JsonPrimitive(host)
            patched["endpoint_h2_v6"] = JsonPrimitive(host)
        } else {
            patched["endpoint_v4"] = JsonPrimitive(host)
            patched["endpoint_h2_v4"] = JsonPrimitive(host)
        }
        val tmp = File(context.filesDir, ".veil_warp_rt.json")
        tmp.writeText(JsonObject(patched).toString(), Charsets.UTF_8)
        setOwnerOnly(tmp)
        tempRuntimeConfig = tmp
        return tmp to port
    }

    private fun parseCustomEndpoint(raw: String): Pair<String, Int?> {
        val s = raw.trim()
        val host: String
        var port: Int? = null
        if (s.startsWith("[")) {
            val end = s.indexOf(']')
            require(end > 1) { "Invalid IPv6 endpoint: $raw" }
            host = s.substring(1, end)
            val rest = s.substring(end + 1)
            if (rest.startsWith(":")) {
                port = rest.substring(1).toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid endpoint port: $raw")
            }
        } else if (s.count { it == ':' } == 1) {
            host = s.substringBefore(':')
            port = s.substringAfter(':').toIntOrNull()
                ?: throw IllegalArgumentException("Invalid endpoint port: $raw")
        } else {
            host = s
        }
        if (port != null) require(port in 1..65535) { "Endpoint port out of range: $port" }
        // Validate IP literal
        require(runCatching { InetAddress.getByName(host) }.isSuccess) { "Invalid endpoint IP: $host" }
        return host to port
    }

    private fun setOwnerOnly(file: File) {
        runCatching {
            file.setReadable(false, false)
            file.setReadable(true, true)
            file.setWritable(false, false)
            file.setWritable(true, true)
        }
    }

    /**
     * Tiny loopback HTTP CONNECT relay used ONLY during `libusque.so register` so Android's
     * native DNS (and optional Cloudflare Bridge) resolves `api.cloudflareclient.com`.
     */
    private class EphemeralConnectRelay(private val bridgeUrl: String?) {
        private val running = AtomicBoolean(false)
        private var ss: ServerSocket? = null
        private var pool: ExecutorService? = null

        fun start(): Int {
            running.set(true)
            val srv = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
            ss = srv
            val exec = Executors.newCachedThreadPool()
            pool = exec
            exec.execute {
                while (running.get()) {
                    val client = try {
                        srv.accept()
                    } catch (_: Throwable) {
                        break
                    }
                    exec.execute { handle(client) }
                }
            }
            return srv.localPort
        }

        private fun handle(client: Socket) {
            client.soTimeout = 15_000
            try {
                val inp = BufferedInputStream(client.getInputStream())
                val out = client.getOutputStream()
                val buf = ByteArrayOutputStream()
                var p3 = 0; var p2 = 0; var p1 = 0
                while (buf.size() < 16_384) {
                    val b = inp.read()
                    if (b < 0) return
                    buf.write(b)
                    if (p3 == '\r'.code && p2 == '\n'.code && p1 == '\r'.code && b == '\n'.code) break
                    p3 = p2; p2 = p1; p1 = b
                }
                val firstLine = buf.toString(Charsets.ISO_8859_1.name()).substringBefore("\r\n")
                val parts = firstLine.split(' ')
                if (parts.size < 3 || !parts[0].equals("CONNECT", ignoreCase = true)) {
                    out.write("HTTP/1.1 405 Method Not Allowed\r\n\r\n".toByteArray())
                    out.flush()
                    return
                }
                val authority = parts[1].trim()
                val host = authority.substringBeforeLast(':').trim('[', ']')
                val port = authority.substringAfterLast(':').toIntOrNull() ?: 443

                val directSock = runCatching {
                    val ip = InetAddress.getAllByName(host).firstOrNull { it is Inet4Address }?.hostAddress ?: host
                    Socket().apply { connect(InetSocketAddress(ip, port), 8_000) }
                }.getOrNull()

                if (directSock != null) {
                    out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
                    out.flush()
                    client.soTimeout = 0
                    val t = pool?.submit {
                        runCatching { directSock.getInputStream().copyTo(out) }
                        runCatching { client.close() }
                    }
                    runCatching { inp.copyTo(directSock.getOutputStream()) }
                    runCatching { directSock.close() }
                    runCatching { t?.get() }
                } else if (!bridgeUrl.isNullOrBlank()) {
                    val br = BridgeWebSocketTunnel.openRawStream(bridgeUrl, host, port)
                    out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
                    out.flush()
                    client.soTimeout = 0
                    val t = pool?.submit {
                        runCatching { br.input.copyTo(out) }
                        runCatching { client.close() }
                    }
                    runCatching { inp.copyTo(br.output) }
                    runCatching { br.close() }
                    runCatching { t?.get() }
                } else {
                    out.write("HTTP/1.1 502 Bad Gateway\r\n\r\n".toByteArray())
                    out.flush()
                }
            } catch (_: Throwable) {
            } finally {
                runCatching { client.close() }
            }
        }

        fun stop() {
            running.set(false)
            runCatching { ss?.close() }
            ss = null
            pool?.shutdownNow()
            pool = null
        }
    }
}
