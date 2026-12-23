package dev.veil.android.vpn

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Local SOCKS5 (RFC 1928 TCP CONNECT + UDP ASSOCIATE) + HTTP CONNECT proxy running inside Veil
 * Android. Tunnels through Firefox VPN Fastly servers (or Cloudflare Worker Bridge), applies
 * Veil's tracker blocklist before dialing upstream, and intercepts port-53 DNS into DoH inside VPN.
 */
class VeilSocksProxyServer(
    private val server: VpnServer,
    private val passProvider: () -> String,
    private val onPassRefused: (String) -> Unit = {},
    private val isDomainBlocked: (String) -> Boolean = { false },
    private val onQueryLogged: (domain: String, blocked: Boolean, upstream: String) -> Unit = { _, _, _ -> },
    private val bridgeUrl: String? = null,
    private val bypassDomains: Set<String> = emptySet(),
    private val listenHost: String = "127.0.0.1",
    private val requestedPort: Int = 0,
    private val socks5UpstreamPort: Int = 0,
    private val customUpstreamConnector: ((String, Int) -> Pair<InputStream, OutputStream>)? = null
) {
    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private var pool: ExecutorService? = null
    private val udpSockets = CopyOnWriteArraySet<DatagramSocket>()
    @Volatile
    private var dohClient: OkHttpClient? = null

    val bytesUp = AtomicLong(0L)
    val bytesDown = AtomicLong(0L)
    val blockedTrackers = AtomicLong(0L)

    val boundPort: Int
        get() = serverSocket?.localPort ?: 0

    val isRunning: Boolean
        get() = running.get()

    fun start(): Int {
        if (running.getAndSet(true)) return boundPort
        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress(InetAddress.getByName(listenHost), requestedPort))
        serverSocket = ss
        val exec = Executors.newCachedThreadPool()
        pool = exec
        exec.execute {
            while (running.get()) {
                val client = try {
                    ss.accept()
                } catch (_: Throwable) {
                    break
                }
                exec.execute { handleClient(client) }
            }
        }
        return ss.localPort
    }

    fun stop() {
        running.set(false)
        val client = dohClient
        dohClient = null
        runCatching { client?.connectionPool?.evictAll() }
        runCatching { serverSocket?.close() }
        serverSocket = null
        udpSockets.forEach { runCatching { it.close() } }
        udpSockets.clear()
        pool?.shutdownNow()
        pool = null
    }

    private fun handleClient(client: Socket) {
        client.soTimeout = 15_000
        try {
            val inp = BufferedInputStream(client.getInputStream())
            val out = client.getOutputStream()
            val first = inp.read()
            if (first < 0) return
            if (first == 0x05) {
                handleSocks5(client, inp, out)
            } else {
                handleHttpProxy(client, first, inp, out)
            }
        } catch (_: Throwable) {
            // Connection closed or timed out.
        } finally {
            runCatching { client.close() }
        }
    }

    private fun handleSocks5(client: Socket, inp: InputStream, out: OutputStream) {
        val nMethods = readByte(inp)
        readExact(inp, nMethods)
        out.write(byteArrayOf(0x05, 0x00))
        out.flush()

        val hdr = readExact(inp, 4)
        if (hdr[0].toInt() != 0x05) return
        val cmd = hdr[1].toInt() and 0xFF
        val atyp = hdr[3].toInt() and 0xFF
        val host = when (atyp) {
            0x01 -> InetAddress.getByAddress(readExact(inp, 4)).hostAddress ?: return
            0x03 -> {
                val dlen = readByte(inp)
                String(readExact(inp, dlen), Charsets.UTF_8)
            }
            0x04 -> InetAddress.getByAddress(readExact(inp, 16)).hostAddress ?: return
            else -> {
                out.write(byteArrayOf(0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                out.flush()
                return
            }
        }
        val portBytes = readExact(inp, 2)
        val port = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)

        if (cmd == 0x03) {
            handleUdpAssociate(client, inp, out)
            return
        }
        if (cmd != 0x01) {
            out.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
            return
        }

        if (port == 53) {
            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
            serveTcpDns(inp, out)
            return
        }

        if (!isIpLiteral(host) && isDomainBlocked(host)) {
            blockedTrackers.incrementAndGet()
            onQueryLogged(host, true, "sinkhole")
            out.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
            return
        }

        val upstream = try {
            openUpstream(host, port)
        } catch (_: Throwable) {
            out.write(byteArrayOf(0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
            return
        }

        if (!isIpLiteral(host)) {
            onQueryLogged(host, false, if (shouldBypassDirect(host)) "direct" else "vpn")
        }
        out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        out.flush()
        client.soTimeout = 0
        pipeBidirectional(inp, out, upstream)
    }

    private fun handleUdpAssociate(client: Socket, inp: InputStream, out: OutputStream) {
        val udp = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        udpSockets.add(udp)
        val localPort = udp.localPort
        out.write(
            byteArrayOf(
                0x05, 0x00, 0x00, 0x01,
                127, 0, 0, 1,
                ((localPort ushr 8) and 0xFF).toByte(),
                (localPort and 0xFF).toByte()
            )
        )
        out.flush()

        val exec = pool
        val relayJob = exec?.submit {
            val buf = ByteArray(4096)
            while (running.get() && !udp.isClosed) {
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    udp.receive(pkt)
                } catch (_: Throwable) {
                    break
                }
                val parsed = MasqueUdpCodec.parseSocks5Udp(pkt.data, pkt.length) ?: continue
                if (parsed.port == 53) {
                    val srcAddr = pkt.address
                    val srcPort = pkt.port
                    exec.execute {
                        val resp = resolveDnsInTunnel(parsed.payload) ?: return@execute
                        val wrapped = MasqueUdpCodec.buildSocks5Udp(parsed.host, parsed.port, resp)
                        runCatching { udp.send(DatagramPacket(wrapped, wrapped.size, srcAddr, srcPort)) }
                    }
                }
                // QUIC UDP/80 and UDP/443 intentionally dropped so browsers use fast TCP inside tunnel.
            }
        }

        // Wait until controlling TCP socket closes.
        client.soTimeout = 0
        runCatching {
            val tmp = ByteArray(64)
            while (inp.read(tmp) > 0) {
                // Keep alive.
            }
        }
        udpSockets.remove(udp)
        runCatching { udp.close() }
        relayJob?.cancel(true)
    }

    private fun handleHttpProxy(client: Socket, firstByte: Int, inp: InputStream, out: OutputStream) {
        val headBuf = ByteArrayOutputStream()
        headBuf.write(firstByte)
        var prev3 = 0
        var prev2 = 0
        var prev1 = firstByte
        while (headBuf.size() < 32_768) {
            val b = inp.read()
            if (b < 0) return
            headBuf.write(b)
            if (prev3 == '\r'.code && prev2 == '\n'.code && prev1 == '\r'.code && b == '\n'.code) break
            prev3 = prev2
            prev2 = prev1
            prev1 = b
        }
        val head = headBuf.toString(Charsets.ISO_8859_1.name())
        val firstLine = head.substringBefore("\r\n")
        val parts = firstLine.split(' ')
        if (parts.size < 3) return
        val method = parts[0].uppercase()
        val target = parts[1]

        if (method != "CONNECT") {
            out.write("HTTP/1.1 405 Method Not Allowed\r\n\r\n".toByteArray())
            out.flush()
            return
        }
        val (host, port) = parseHostPort(target)
        if (host.isBlank()) {
            out.write("HTTP/1.1 400 Bad Request\r\n\r\n".toByteArray())
            out.flush()
            return
        }
        if (!isIpLiteral(host) && isDomainBlocked(host)) {
            blockedTrackers.incrementAndGet()
            onQueryLogged(host, true, "sinkhole")
            out.write("HTTP/1.1 403 Forbidden\r\n\r\n".toByteArray())
            out.flush()
            return
        }
        val upstream = try {
            openUpstream(host, port)
        } catch (_: Throwable) {
            out.write("HTTP/1.1 502 Bad Gateway\r\n\r\n".toByteArray())
            out.flush()
            return
        }
        out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
        out.flush()
        client.soTimeout = 0
        pipeBidirectional(inp, out, upstream)
    }

    private fun serveTcpDns(inp: InputStream, out: OutputStream) {
        val lenB = readExact(inp, 2)
        val qlen = ((lenB[0].toInt() and 0xFF) shl 8) or (lenB[1].toInt() and 0xFF)
        if (qlen !in 12..4096) return
        val query = readExact(inp, qlen)
        val resp = resolveDnsInTunnel(query) ?: return
        out.write(byteArrayOf(((resp.size ushr 8) and 0xFF).toByte(), (resp.size and 0xFF).toByte()))
        out.write(resp)
        out.flush()
    }

    fun resolveDnsInTunnel(dnsQuery: ByteArray): ByteArray? {
        val qname = parseDnsQname(dnsQuery)
        if (qname != null && isDomainBlocked(qname)) {
            blockedTrackers.incrementAndGet()
            onQueryLogged(qname, true, "sinkhole")
            return buildDnsNxdomain(dnsQuery)
        }
        val port = boundPort
        if (port <= 0) return null
        return runCatching {
            val client = dohClient ?: synchronized(this) {
                dohClient ?: OkHttpClient.Builder()
                    .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port)))
                    .protocols(listOf(Protocol.HTTP_1_1))
                    .connectTimeout(8, TimeUnit.SECONDS)
                    .readTimeout(8, TimeUnit.SECONDS)
                    .followRedirects(false)
                    .build()
                    .also { dohClient = it }
            }
            val req = Request.Builder()
                .url("https://$DOH_HOST/dns-query")
                .header("Accept", "application/dns-message")
                .post(dnsQuery.toRequestBody("application/dns-message".toMediaType()))
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val body = resp.body?.bytes() ?: return@use null
                if (body.size < 12) return@use null
                if (qname != null) onQueryLogged(qname, false, "DoH-VPN")
                body
            }
        }.getOrNull()
    }

    private data class UpstreamHandle(
        val input: InputStream,
        val output: OutputStream,
        val socket: Socket? = null,
        val closeable: AutoCloseable? = null
    ) : AutoCloseable {
        override fun close() {
            runCatching { closeable?.close() }
            runCatching { socket?.close() }
        }
    }

    private fun openUpstream(targetHost: String, targetPort: Int): UpstreamHandle {
        customUpstreamConnector?.let { conn ->
            val (i, o) = conn(targetHost, targetPort)
            return UpstreamHandle(i, o)
        }
        if (shouldBypassDirect(targetHost)) {
            val s = Socket()
            s.connect(InetSocketAddress(targetHost, targetPort), 10_000)
            return UpstreamHandle(s.getInputStream(), s.getOutputStream(), socket = s)
        }
        if (socks5UpstreamPort in 1..65535) {
            return dialSocks5Upstream(socks5UpstreamPort, targetHost, targetPort)
        }

        val effPort = if (targetPort in 5228..5230) 443 else targetPort
        var lastError: Throwable? = null
        for (attempt in 0..1) {
            val token = passProvider()
            val useBridge = if (attempt == 1 || !server.viaBridge.isNullOrBlank()) (server.viaBridge ?: bridgeUrl) else null
            try {
                if (!useBridge.isNullOrBlank()) {
                    val br = BridgeWebSocketTunnel.openRawStream(useBridge, server.hostname, server.port)
                    // Wrap raw bridge socket stream using local loopback pair so SSLSocket can handshake cleanly.
                    val pair = wrapBridgeWithTls(br, server.hostname, server.port)
                    sendHttpConnect(pair.input, pair.output, targetHost, effPort, token)
                    return pair
                }
                val tls = dialFastlyTls(server)
                try {
                    sendHttpConnect(tls.inputStream, tls.outputStream, targetHost, effPort, token)
                    return UpstreamHandle(tls.inputStream, tls.outputStream, socket = tls)
                } catch (e: Throwable) {
                    runCatching { tls.close() }
                    throw e
                }
            } catch (e: AuthRefusedException) {
                lastError = e
                onPassRefused(token)
            } catch (e: Throwable) {
                lastError = e
                if (bridgeUrl.isNullOrBlank()) break
            }
        }
        throw IOException("Upstream VPN connect failed for $targetHost:$targetPort", lastError)
    }

    private fun wrapBridgeWithTls(
        br: BridgeWebSocketTunnel.BridgeSocketStreams,
        sniHost: String,
        port: Int
    ): UpstreamHandle {
        val localSrv = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val clientSock = Socket("127.0.0.1", localSrv.localPort)
        val serverSide = localSrv.accept()
        localSrv.close()
        val exec = pool ?: Executors.newCachedThreadPool()
        exec.execute {
            runCatching { br.input.copyTo(serverSide.getOutputStream()) }
            runCatching { serverSide.close() }
            runCatching { br.close() }
        }
        exec.execute {
            runCatching { serverSide.getInputStream().copyTo(br.output) }
            runCatching { serverSide.close() }
            runCatching { br.close() }
        }
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val tls = factory.createSocket(clientSock, sniHost, port, true) as SSLSocket
        val params = tls.sslParameters
        params.serverNames = listOf(SNIHostName(sniHost))
        params.applicationProtocols = arrayOf("http/1.1")
        tls.sslParameters = params
        tls.soTimeout = 12_000
        tls.startHandshake()
        tls.soTimeout = 0
        return UpstreamHandle(tls.inputStream, tls.outputStream, socket = tls, closeable = br)
    }

    private fun dialSocks5Upstream(
        upstreamPort: Int,
        targetHost: String,
        targetPort: Int
    ): UpstreamHandle {
        val sock = Socket()
        try {
            sock.connect(InetSocketAddress("127.0.0.1", upstreamPort), 10_000)
            sock.soTimeout = 12_000
            val inp = sock.getInputStream()
            val out = sock.getOutputStream()

            // RFC 1928 no-auth greeting
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greet = readExact(inp, 2)
            if (greet[0].toInt() != 0x05 || greet[1].toInt() != 0x00) {
                throw IOException("Upstream SOCKS5 auth failed")
            }

            // Build CONNECT request (ATYP: IPv4 / IPv6 / Domain)
            val cleanHost = targetHost.trim().trim('[', ']')
            val req = ByteArrayOutputStream()
            req.write(byteArrayOf(0x05, 0x01, 0x00))
            val literalAddr = if (isIpLiteral(cleanHost)) {
                runCatching { InetAddress.getByName(cleanHost).address }.getOrNull()
            } else null
            when (literalAddr?.size) {
                4 -> {
                    req.write(0x01)
                    req.write(literalAddr)
                }
                16 -> {
                    req.write(0x04)
                    req.write(literalAddr)
                }
                else -> {
                    val hostBytes = cleanHost.toByteArray(Charsets.UTF_8)
                    if (hostBytes.size > 255) throw IOException("Hostname too long for SOCKS5")
                    req.write(0x03)
                    req.write(hostBytes.size)
                    req.write(hostBytes)
                }
            }
            req.write((targetPort ushr 8) and 0xFF)
            req.write(targetPort and 0xFF)
            out.write(req.toByteArray())
            out.flush()

            val rep = readExact(inp, 4)
            if (rep[0].toInt() != 0x05 || rep[1].toInt() != 0x00) {
                throw IOException("Upstream SOCKS5 CONNECT rejected (rep=${rep[1].toInt() and 0xFF})")
            }
            when (rep[3].toInt() and 0xFF) {
                0x01 -> readExact(inp, 6)
                0x04 -> readExact(inp, 18)
                0x03 -> {
                    val dlen = readByte(inp)
                    readExact(inp, dlen + 2)
                }
                else -> throw IOException("Unsupported upstream SOCKS5 ATYP")
            }
            sock.soTimeout = 0
            return UpstreamHandle(inp, out, socket = sock)
        } catch (t: Throwable) {
            runCatching { sock.close() }
            throw t
        }
    }

    private fun dialFastlyTls(srv: VpnServer): SSLSocket {
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val targetIp = srv.resolvedIp
            ?: InetAddress.getAllByName(srv.hostname).firstOrNull { it is Inet4Address }?.hostAddress
            ?: srv.hostname
        val sock = factory.createSocket() as SSLSocket
        val params = sock.sslParameters
        params.serverNames = listOf(SNIHostName(srv.hostname))
        params.applicationProtocols = arrayOf("http/1.1")
        sock.sslParameters = params
        sock.connect(InetSocketAddress(targetIp, srv.port), 10_000)
        sock.soTimeout = 12_000
        sock.startHandshake()
        sock.soTimeout = 0
        return sock
    }

    private class AuthRefusedException(msg: String) : IOException(msg)

    private fun sendHttpConnect(
        inp: InputStream,
        out: OutputStream,
        targetHost: String,
        targetPort: Int,
        passToken: String
    ) {
        val hostFmt = if (targetHost.contains(':') && !targetHost.startsWith("[")) "[$targetHost]" else targetHost
        val authority = "$hostFmt:$targetPort"
        val req = (
            "CONNECT $authority HTTP/1.1\r\n" +
                "Host: $authority\r\n" +
                "Proxy-Authorization: Bearer $passToken\r\n" +
                "Proxy-Connection: Keep-Alive\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)
        out.write(req)
        out.flush()

        val headBuf = ByteArrayOutputStream()
        var p3 = 0
        var p2 = 0
        var p1 = 0
        while (headBuf.size() < 32_768) {
            val b = inp.read()
            if (b < 0) throw IOException("VPN server closed before CONNECT response")
            headBuf.write(b)
            if (p3 == '\r'.code && p2 == '\n'.code && p1 == '\r'.code && b == '\n'.code) break
            p3 = p2; p2 = p1; p1 = b
        }
        val headText = headBuf.toString(Charsets.ISO_8859_1.name())
        val statusLine = headText.substringBefore("\r\n")
        val code = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
        if (code != 200) {
            if (code == 401 || code == 407 || headText.lowercase().contains("x-fastly-proxy-auth-failed")) {
                throw AuthRefusedException("VPN proxy pass refused: $statusLine")
            }
            throw IOException("VPN CONNECT rejected: $statusLine")
        }
    }

    private fun pipeBidirectional(cIn: InputStream, cOut: OutputStream, up: UpstreamHandle) {
        val exec = pool ?: return
        val downTask = exec.submit {
            val buf = ByteArray(32_768)
            try {
                while (true) {
                    val n = up.input.read(buf)
                    if (n <= 0) break
                    bytesDown.addAndGet(n.toLong())
                    cOut.write(buf, 0, n)
                    cOut.flush()
                }
            } catch (_: Throwable) {
            } finally {
                runCatching { cOut.close() }
            }
        }
        val buf = ByteArray(32_768)
        try {
            while (true) {
                val n = cIn.read(buf)
                if (n <= 0) break
                bytesUp.addAndGet(n.toLong())
                up.output.write(buf, 0, n)
                up.output.flush()
            }
        } catch (_: Throwable) {
        } finally {
            up.close()
            runCatching { downTask.get() }
        }
    }

    fun shouldBypassDirect(host: String): Boolean {
        val clean = host.trim().lowercase().trim('[', ']', '.')
        if (clean == "localhost" || clean.endsWith(".local")) return true
        if (isPrivateIp(clean)) return true
        if (bypassDomains.isEmpty()) return false
        val parts = clean.split('.')
        for (i in parts.indices) {
            val suffix = parts.subList(i, parts.size).joinToString(".")
            if (suffix in bypassDomains || ".$suffix" in bypassDomains) return true
        }
        return false
    }

    companion object {
        private const val DOH_HOST = "cloudflare-dns.com"

        private fun readByte(inp: InputStream): Int {
            val b = inp.read()
            if (b < 0) throw EOFException()
            return b and 0xFF
        }

        private fun readExact(inp: InputStream, count: Int): ByteArray {
            val out = ByteArray(count)
            var off = 0
            while (off < count) {
                val n = inp.read(out, off, count - off)
                if (n <= 0) throw EOFException()
                off += n
            }
            return out
        }

        private fun parseHostPort(authority: String): Pair<String, Int> {
            val s = authority.trim()
            if (s.startsWith("[")) {
                val end = s.indexOf(']')
                if (end < 0) return "" to 443
                val host = s.substring(1, end)
                val port = s.substring(end + 1).removePrefix(":").toIntOrNull() ?: 443
                return host to port
            }
            val idx = s.lastIndexOf(':')
            return if (idx > 0) {
                s.substring(0, idx) to (s.substring(idx + 1).toIntOrNull() ?: 443)
            } else {
                s to 443
            }
        }

        private fun isIpLiteral(host: String): Boolean {
            val h = host.trim('[', ']')
            return h.isNotEmpty() && h.all { it.isDigit() || it == '.' || it == ':' || it in 'a'..'f' || it in 'A'..'F' } &&
                (h.contains('.') || h.contains(':'))
        }

        private fun isPrivateIp(host: String): Boolean {
            if (!isIpLiteral(host)) return false
            val addr = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return false
            return addr.isLoopbackAddress || addr.isSiteLocalAddress || addr.isLinkLocalAddress ||
                (addr is Inet4Address && (addr.address[0].toInt() and 0xFF) == 100 && ((addr.address[1].toInt() and 0xC0) == 64))
        }

        fun parseDnsQname(wire: ByteArray): String? {
            if (wire.size < 17) return null
            var pos = 12
            val labels = mutableListOf<String>()
            while (pos < wire.size) {
                val len = wire[pos].toInt() and 0xFF
                if (len == 0) break
                if ((len and 0xC0) != 0 || pos + 1 + len > wire.size) return null
                labels.add(String(wire, pos + 1, len, Charsets.US_ASCII).lowercase())
                pos += 1 + len
            }
            return labels.takeIf { it.isNotEmpty() }?.joinToString(".")
        }

        fun buildDnsNxdomain(query: ByteArray): ByteArray {
            if (query.size < 12) return ByteArray(0)
            var pos = 12
            while (pos < query.size) {
                val len = query[pos].toInt() and 0xFF
                if (len == 0) { pos++; break }
                if ((len and 0xC0) != 0) { pos += 2; break }
                pos += 1 + len
            }
            val qEnd = minOf(query.size, pos + 4)
            val out = ByteArrayOutputStream(qEnd)
            out.write(query[0].toInt())
            out.write(query[1].toInt())
            out.write(0x80 or (query[2].toInt() and 0x01))
            out.write(0x83) // RA=1, RCODE=3 (NXDOMAIN)
            out.write(byteArrayOf(0, 1, 0, 0, 0, 0, 0, 0))
            out.write(query, 12, qEnd - 12)
            return out.toByteArray()
        }

        private fun indexOfCrlfCrlf(data: ByteArray): Int {
            for (i in 0..data.size - 4) {
                if (data[i] == '\r'.code.toByte() && data[i + 1] == '\n'.code.toByte() &&
                    data[i + 2] == '\r'.code.toByte() && data[i + 3] == '\n'.code.toByte()
                ) return i
            }
            return -1
        }
    }
}
