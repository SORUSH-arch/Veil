package dev.veil.android.vpn

import dev.veil.android.core.BlocklistManager
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.Socket

class VeilVpnProtocolTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `fxa hkdf and hawk header match Python desktop reference vector byte-for-byte`() {
        val sessionToken = "a1b2c3d4".repeat(8)
        val creds = FxaAuthManager.deriveSessionCredentials(sessionToken)
        assertEquals(
            "c39eba29d01cc32682da06f85ff64c12e020867ca7ed59bdc9cb283ecd0200bf",
            creds.tokenId
        )
        val macHex = creds.macKey.joinToString("") { "%02x".format(it) }
        assertEquals(
            "8be2982e6b2b94a7f446e2955369edb0b273efe2e28549e9e1d05b453e63d35c",
            macHex
        )

        val body = """{"grant_type":"fxa-credentials"}""".toByteArray(Charsets.UTF_8)
        val hawk = FxaAuthManager.buildHawkHeader(
            method = "POST",
            url = "https://api.accounts.firefox.com/v1/oauth/token",
            creds = creds,
            body = body,
            contentType = "application/json",
            tsSec = 1700000000L,
            nonce = "abc123"
        )
        assertEquals(
            """Hawk id="c39eba29d01cc32682da06f85ff64c12e020867ca7ed59bdc9cb283ecd0200bf", ts="1700000000", nonce="abc123", hash="435CyyM9e9tNBANNWPHNYwl1V0vi8O30nJpnsQZM3qQ=", mac="LqCxk0FWdPN7vvbw+Ixq3C/CdWWKaTgJARVbgwcFrw8="""",
            hawk
        )
    }

    @Test
    fun `fxa oauth exchange retries cleanly on errno 111 clock skew`() {
        val server = MockWebServer()
        server.enqueue(
            MockResponse()
                .setResponseCode(401)
                .setBody("""{"errno":111,"message":"Invalid timestamp","serverTime":1700000500}""")
        )
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody("""{"access_token":"jwt.access.tok","expires_in":86400}""")
        )
        server.start()
        try {
            val mgr = FxaAuthManager(
                storeFile = tempFolder.newFile("auth.json"),
                apiBase = server.url("/v1").toString().trimEnd('/')
            )
            val acct = MozillaAccount(sessionToken = "a1b2c3d4".repeat(8), verified = true)
            val cached = mgr.getAccessToken(acct, forceRefresh = true)
            assertEquals("jwt.access.tok", cached.token)
            assertEquals(2, server.requestCount)
            val req1 = server.takeRequest()
            val req2 = server.takeRequest()
            assertTrue(req1.requestLine.endsWith("HTTP/1.1"))
            assertNull(req1.getHeader("User-Agent"))
            assertTrue(req1.getHeader("Authorization")?.startsWith("Hawk id=") == true)
            assertTrue(req2.getHeader("Authorization")?.contains("""ts="1700000500"""") == true)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun `guardian pass parses jwt times and quota headers`() {
        val server = MockWebServer()
        // Payload: {"nbf":1700000000,"exp":1700003600}
        val jwt = "eyJhbGciOiJSUzI1NiJ9.eyJuYmYiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMzYwMH0.sig"
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .addHeader("X-Quota-Limit", "53687091200")
                .addHeader("X-Quota-Remaining", "42949672960")
                .setBody("""{"token":"$jwt"}""")
        )
        server.start()
        try {
            val client = GuardianClient(
                baseUrl = server.url("").toString().trimEnd('/'),
                cacheFile = tempFolder.newFile("servers.json")
            )
            val (pass, quota) = client.fetchPass("access-tok")
            val req = server.takeRequest()
            assertTrue(req.requestLine.endsWith("HTTP/1.1"))
            assertNull(req.getHeader("User-Agent"))
            assertEquals(jwt, pass.token)
            assertTrue(pass.expiresAtMs > pass.notBeforeMs)
            assertFalse(pass.shouldRotate(nowMs = pass.notBeforeMs))
            assertNotNull(quota)
            assertEquals(53687091200L, quota!!.limitBytes)
            assertEquals(42949672960L, quota.remainingBytes)
            assertEquals(10737418240L, quota.usedBytes)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun `guardian serverlist parses locked flag and fallback uses fastly masque port 2499`() {
        val raw = """
            {
              "data": [
                {
                  "code": "DE",
                  "name": "Germany",
                  "locked": false,
                  "servers": [{"hostname": "muc139.m1.fastly-masque.net", "port": 2499}]
                },
                {
                  "code": "NL",
                  "name": "Netherlands",
                  "locked": true,
                  "servers": [{"hostname": "ams123.m1.fastly-masque.net", "port": 2499}]
                },
                {
                  "code": "REC",
                  "name": "Recommended",
                  "locked": true,
                  "servers": [{"hostname": "p.m1.fastly-masque.net", "port": 2499}]
                }
              ]
            }
        """.trimIndent()
        val parsed = GuardianClient.parseServerListJson(raw).associateBy { it.code }
        assertTrue(parsed["DE"]?.free == true)
        assertTrue(parsed["NL"]?.free == false)
        assertTrue(parsed["REC"]?.free == true)
        assertTrue(GuardianClient.FALLBACK_LOCATIONS.size >= 6)
        assertTrue(
            GuardianClient.FALLBACK_LOCATIONS.all { loc ->
                loc.servers.all { it.hostname.endsWith(".m1.fastly-masque.net") && it.port == 2499 }
            }
        )
    }

    @Test
    fun `masque varint datagram capsule and socks5 udp codecs roundtrip`() {
        for (v in listOf(0L, 63L, 64L, 16383L, 16384L, 1073741823L, 1073741824L)) {
            val enc = MasqueUdpCodec.encodeVarint(v)
            val dec = MasqueUdpCodec.decodeVarint(enc, 0)
            assertEquals(v to enc.size, dec)
        }

        val c1 = MasqueUdpCodec.encodeDatagramCapsule("pkt-one".toByteArray())
        val c2 = MasqueUdpCodec.encodeDatagramCapsule("pkt-two".toByteArray())
        val (payloads, leftover) = MasqueUdpCodec.decodeDatagramCapsules(c1 + c2 + c1.copyOf(2))
        assertEquals(2, payloads.size)
        assertArrayEquals("pkt-one".toByteArray(), payloads[0])
        assertArrayEquals("pkt-two".toByteArray(), payloads[1])
        assertEquals(2, leftover.size)

        val udpPkt = MasqueUdpCodec.buildSocks5Udp("example.org", 3478, "stun".toByteArray())
        val parsed = MasqueUdpCodec.parseSocks5Udp(udpPkt)
        assertNotNull(parsed)
        assertEquals("example.org", parsed!!.host)
        assertEquals(3478, parsed.port)
        assertArrayEquals("stun".toByteArray(), parsed.payload)
    }

    @Test
    fun `cloudflare bridge url validation and worker script generation`() {
        assertEquals(
            "https://veil.example.workers.dev/SecretKey_12345678",
            BridgeWebSocketTunnel.parseBridgeUrl("https://veil.example.workers.dev/SecretKey_12345678")
        )
        assertNull(BridgeWebSocketTunnel.parseBridgeUrl("http://veil.example.workers.dev/SecretKey_12345678"))
        assertNull(BridgeWebSocketTunnel.parseBridgeUrl("https://veil.example.workers.dev/short"))

        val (key, script) = BridgeWebSocketTunnel.generateWorkerJs()
        assertTrue(key.length >= 16)
        assertTrue(script.contains("""const KEY = "$key";"""))
        assertTrue(script.contains("WebSocketPair"))
    }

    @Test
    fun `local socks5 proxy blocks tracker domains via Veil blocklist`() = runBlocking {
        val blocklist = BlocklistManager(tempFolder.newFolder("bl"))
        val logged = mutableListOf<Triple<String, Boolean, String>>()
        val proxy = VeilSocksProxyServer(
            server = VpnServer(hostname = "de.ppm.mozilla.org", port = 443, countryCode = "DE"),
            passProvider = { "dummy.jwt.pass" },
            onPassRefused = {},
            isDomainBlocked = { host -> blocklist.isBlocked(host) },
            onQueryLogged = { dom, blocked, up -> logged.add(Triple(dom, blocked, up)) },
            listenHost = "127.0.0.1",
            requestedPort = 0
        )
        val port = proxy.start()
        assertTrue(port in 1024..65535)
        try {
            Socket("127.0.0.1", port).use { sock ->
                sock.soTimeout = 3000
                val out = DataOutputStream(sock.getOutputStream())
                val inp = DataInputStream(sock.getInputStream())
                // SOCKS5 greeting
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                out.flush()
                val greet = ByteArray(2)
                inp.readFully(greet)
                assertArrayEquals(byteArrayOf(0x05, 0x00), greet)

                // Request tracker domain doubleclick.net:443
                val host = "doubleclick.net".toByteArray(Charsets.UTF_8)
                out.write(byteArrayOf(0x05, 0x01, 0x00, 0x03, host.size.toByte()))
                out.write(host)
                out.writeShort(443)
                out.flush()
                val reply = ByteArray(10)
                inp.readFully(reply)
                assertEquals(0x02.toByte(), reply[1])
            }
            assertTrue(proxy.blockedTrackers.get() >= 1L)
            assertTrue(logged.any { it.first == "doubleclick.net" && it.second })
            assertFalse(blocklist.isBlocked("example.com"))
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun `fxa falls back to webview transport when direct okHttp gets HTTP 406`() {
        val server = MockWebServer()
        server.enqueue(MockResponse().setResponseCode(406).addHeader("Via", "1.1 varnish").setBody(""))
        server.start()
        try {
            var capturedHawk = ""
            var capturedUrl = ""
            val mgr = FxaAuthManager(
                storeFile = tempFolder.newFile("auth_wv_ok.json"),
                apiBase = server.url("/v1").toString().trimEnd('/'),
                webViewFallback = { url, hawk, _ ->
                    capturedUrl = url
                    capturedHawk = hawk
                    FxaHttpResult(200, """{"access_token":"wv.jwt.tok","expires_in":86400}""", via = "webview")
                }
            )
            val acct = MozillaAccount(sessionToken = "a1b2c3d4".repeat(8), verified = true)
            val cached = mgr.getAccessToken(acct, forceRefresh = true)
            assertEquals("wv.jwt.tok", cached.token)
            assertTrue(capturedUrl.endsWith("/v1/oauth/token"))
            assertTrue(capturedHawk.startsWith("Hawk id="))
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun `fxa surfaces multi-transport 406 diagnostics when both direct and webview get 406`() {
        val server = MockWebServer()
        server.enqueue(MockResponse().setResponseCode(406).addHeader("Via", "1.1 varnish").setBody(""))
        server.start()
        try {
            val mgr = FxaAuthManager(
                storeFile = tempFolder.newFile("auth_wv_406.json"),
                apiBase = server.url("/v1").toString().trimEnd('/'),
                webViewFallback = { _, _, _ -> FxaHttpResult(406, "", via = "webview") }
            )
            val acct = MozillaAccount(sessionToken = "a1b2c3d4".repeat(8), verified = true)
            val ex = try {
                mgr.getAccessToken(acct, forceRefresh = true)
                null
            } catch (e: FxaAuthException) {
                e
            }
            assertNotNull(ex)
            assertEquals(406, ex!!.statusCode)
            assertTrue("Expected direct=406 in ${ex.message}", ex.message!!.contains("direct=406"))
            assertTrue("Expected webview=406 in ${ex.message}", ex.message!!.contains("webview=406"))
            assertTrue("Expected via=1.1 varnish in ${ex.message}", ex.message!!.contains("via=1.1 varnish"))
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun `bridge chunked transfer encoding decoder handles multi-chunk bodies`() {
        val chunked = "5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n".toByteArray(Charsets.US_ASCII)
        val decoded = BridgeWebSocketTunnel.decodeChunkedBody(chunked)
        assertEquals("hello world", String(decoded, Charsets.UTF_8))
    }
}
