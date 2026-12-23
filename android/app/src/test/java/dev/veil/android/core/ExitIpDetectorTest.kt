package dev.veil.android.core

import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.TimeUnit

class ExitIpDetectorTest {
    private lateinit var server: MockWebServer

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    private fun testClient(): OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(2, TimeUnit.SECONDS)
        .readTimeout(2, TimeUnit.SECONDS)
        .followRedirects(false)
        .build()

    @Test
    fun `parses geojs primary response and caches within TTL`() {
        var fakeClock = 100.0
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody(
                    """
                    {
                      "ip": "198.51.100.42",
                      "country_code": "DE",
                      "country": "Germany",
                      "city": "Frankfurt",
                      "timezone": "Europe/Berlin",
                      "latitude": "50.1109",
                      "longitude": "8.6821",
                      "organization_name": "Mullvad VPN"
                    }
                    """.trimIndent()
                )
        )

        val detector = ExitIpDetector(
            cacheTtlSec = 90.0,
            providerOrder = listOf("geojs", "ipwho"),
            clientFactory = { testClient() },
            clockSec = { fakeClock },
            providerUrls = mapOf(
                "geojs" to server.url("/geojs").toString(),
                "ipwho" to server.url("/ipwho").toString()
            ),
            traceUrls = listOf(server.url("/trace").toString())
        )

        val first = detector.detect(networkKey = "vpn0", force = false)
        assertEquals("198.51.100.42", first.ip)
        assertEquals("DE", first.countryCode)
        assertEquals("Europe/Berlin", first.ianaTz)
        assertEquals("Mullvad VPN", first.isp)
        assertEquals(1, server.requestCount)

        // Within TTL: served from cache without network call
        fakeClock = 140.0
        val cached = detector.detect(networkKey = "vpn0", force = false)
        assertEquals(first, cached)
        assertEquals(1, server.requestCount)
    }

    @Test
    fun `honors 429 retry-after cooldown and falls back to ipwho`() {
        var fakeClock = 200.0
        server.enqueue(
            MockResponse()
                .setResponseCode(429)
                .addHeader("Retry-After", "120")
        )
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody(
                    """
                    {
                      "success": true,
                      "ip": "203.0.113.7",
                      "country_code": "NL",
                      "country": "Netherlands",
                      "city": "Amsterdam",
                      "latitude": 52.3676,
                      "longitude": 4.9041,
                      "timezone": { "id": "Europe/Amsterdam", "utc": "+01:00" },
                      "connection": { "isp": "Proton AG" }
                    }
                    """.trimIndent()
                )
        )

        val detector = ExitIpDetector(
            providerOrder = listOf("geojs", "ipwho"),
            clientFactory = { testClient() },
            clockSec = { fakeClock },
            providerUrls = mapOf(
                "geojs" to server.url("/geojs").toString(),
                "ipwho" to server.url("/ipwho").toString()
            ),
            traceUrls = emptyList()
        )

        val info = detector.detect(force = true)
        assertEquals("203.0.113.7", info.ip)
        assertEquals("NL", info.countryCode)
        assertEquals("Europe/Amsterdam", info.ianaTz)
        assertFalse(detector.rateLimited)

        val geojsHealth = detector.providerHealth().first { it.name == "geojs" }
        assertTrue(geojsHealth.inCooldown)
        assertEquals(120.0, geojsHealth.cooldownRemainingSec, 0.1)
    }

    @Test
    fun `extends cache via cloudflare trace when IP is unchanged`() {
        var fakeClock = 10.0
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody(
                    """
                    {
                      "ip": "198.51.100.10",
                      "country": "US",
                      "city": "New York",
                      "timezone": "America/New_York",
                      "loc": "40.7128,-74.0060",
                      "org": "AS13335 Example VPN"
                    }
                    """.trimIndent()
                )
        )
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody("fl=21f1\nh=1.1.1.1\nip=198.51.100.10\nloc=US\n")
        )

        val detector = ExitIpDetector(
            cacheTtlSec = 60.0,
            providerOrder = listOf("ipinfo"),
            clientFactory = { testClient() },
            clockSec = { fakeClock },
            providerUrls = mapOf("ipinfo" to server.url("/ipinfo").toString()),
            traceUrls = listOf(server.url("/trace").toString())
        )

        val first = detector.detect(networkKey = "wifi", force = false)
        assertEquals("America/New_York", first.ianaTz)

        // Advance past TTL: trace probe confirms same IP -> extends cache without hitting ipinfo again
        fakeClock = 100.0
        val extended = detector.detect(networkKey = "wifi", force = false)
        assertEquals(first.ip, extended.ip)
        assertEquals(2, server.requestCount)
    }

    @Test(expected = IllegalStateException::class)
    fun `rejects invalid IANA timezone and fails cleanly when all providers invalid`() {
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody("""{"ip":"198.51.100.1","country_code":"US","timezone":"Mars/Olympus"}""")
        )
        val detector = ExitIpDetector(
            providerOrder = listOf("geojs"),
            clientFactory = { testClient() },
            providerUrls = mapOf("geojs" to server.url("/geojs").toString()),
            traceUrls = emptyList()
        )
        detector.detect(force = true)
    }
}
