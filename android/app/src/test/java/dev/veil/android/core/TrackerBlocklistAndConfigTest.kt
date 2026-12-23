package dev.veil.android.core

import dev.veil.android.ui.screens.ShieldedBrowserScriptBuilder
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class TrackerBlocklistAndConfigTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `tracker blocklist matches exact domains and subdomains`() {
        assertTrue(TrackerBlocklist.isBlockedDomain("doubleclick.net"))
        assertTrue(TrackerBlocklist.isBlockedDomain("sub.ad.doubleclick.net."))
        assertTrue(TrackerBlocklist.isBlockedDomain("GOOGLE-ANALYTICS.COM"))
        assertFalse(TrackerBlocklist.isBlockedDomain("example.com"))
        assertFalse(TrackerBlocklist.isBlockedDomain("notdoubleclick.net"))
    }

    @Test
    fun `blocklist manager parses hosts and wildcard lists and honors whitelist precedence`() {
        val rawFeed = """
            # Comment line
            0.0.0.0 ads.example.net # inline comment
            127.0.0.1 localhost
            *.tracker.example.org
            metrics.vendor.io
            not a valid line here
        """.trimIndent()

        val parsed = BlocklistManager.parseBlocklistText(rawFeed)
        assertTrue("ads.example.net" in parsed)
        assertTrue("tracker.example.org" in parsed)
        assertTrue("metrics.vendor.io" in parsed)
        assertFalse("localhost" in parsed)

        val mgr = BlocklistManager(tempFolder.root)
        mgr.updateCustomRules(
            blocked = listOf("evil.example.com"),
            allowed = listOf("doubleclick.net")
        )
        assertTrue(mgr.isBlocked("sub.evil.example.com"))
        // Whitelist overrides built-in blocklist
        assertFalse(mgr.isBlocked("doubleclick.net"))
        assertFalse(mgr.isBlocked("ad.doubleclick.net"))
    }

    @Test
    fun `hosts builder is marker-delimited, idempotent, and recovers truncated blocks`() {
        val base = "127.0.0.1 localhost\n::1 ip6-localhost\n"
        val enabled = TrackerBlocklist.buildEnabledHostsContent(base)
        assertTrue(TrackerBlocklist.hasVeilMarker(enabled))
        assertTrue(enabled.contains("0.0.0.0 doubleclick.net"))
        assertTrue(enabled.contains(":: doubleclick.net"))

        val reapplied = TrackerBlocklist.buildEnabledHostsContent(enabled)
        assertEquals(enabled, reapplied)

        val stripped = TrackerBlocklist.stripVeilBlocks(enabled)
        assertFalse(TrackerBlocklist.hasVeilMarker(stripped))
        assertTrue(stripped.contains("127.0.0.1 localhost"))

        val truncated = base + TrackerBlocklist.START_MARKER + "\n0.0.0.0 doubleclick.net\n"
        val recovered = TrackerBlocklist.stripVeilBlocks(truncated)
        assertFalse(TrackerBlocklist.hasVeilMarker(recovered))
        assertEquals(base, recovered)
    }

    @Test
    fun `config validation, presets, and atomic json import export`() {
        val file = File(tempFolder.root, "veil_config.json")
        val store = ConfigStore(file)

        val strictRoot = VeilConfig().applyPreset(PresetMode.STRICT, PrivilegeTier.ROOT)
        assertTrue(strictRoot.autoSyncTz)
        assertTrue(strictRoot.enableRootKillSwitch)
        assertTrue(strictRoot.enableRootHostsBlocker)
        assertTrue(strictRoot.enableBackgroundScanGuard)
        assertTrue(strictRoot.localDnsUseDoh)

        val strictStandard = VeilConfig().applyPreset(PresetMode.STRICT, PrivilegeTier.STANDARD)
        assertFalse(strictStandard.autoSyncTz)
        assertFalse(strictStandard.enableRootKillSwitch)
        assertFalse(strictStandard.enableBackgroundScanGuard)

        val custom = strictRoot.copy(
            customLanCidrs = listOf("192.168.50.0/24", "fd00::/8"),
            proxyUrl = "socks5://127.0.0.1:10808",
            upstreamDnsServer = "9.9.9.9",
            localDnsDohUrl = "https://dns.quad9.net/dns-query",
            customBlockedDomains = listOf("ads.test.com"),
            customAllowedDomains = listOf("ok.test.com"),
            vpnAppUidOverride = 10200,
            vpnEngine = "firefox_vpn",
            vpnWarpForceHttp2 = true,
            vpnWarpEndpoint = "162.159.198.2:443"
        )
        store.save(custom)
        val reloaded = store.load()
        assertEquals(custom, reloaded)
        assertEquals("warp_unlimited", VeilConfig(vpnEngine = "bogus").validated().vpnEngine)

        val exported = store.exportJson(reloaded)
        val imported = store.importJson(exported)
        assertEquals(custom, imported)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `config rejects invalid CIDR`() {
        VeilConfig(customLanCidrs = listOf("999.999.0.0/99")).validated()
    }

    @Test(expected = IllegalArgumentException::class)
    fun `config rejects non-https DoH URL`() {
        VeilConfig(localDnsDohUrl = "http://1.1.1.1/dns-query").validated()
    }

    @Test
    fun `country locale mapper and enhanced browser hardening script builder`() {
        assertEquals("de-DE", CountryLocaleMapper.countryToLocale("de"))
        assertEquals("en-US", CountryLocaleMapper.countryToLocale("ZZ"))
        assertTrue(CountryLocaleMapper.buildAcceptLanguageHeader("DE").startsWith("de-DE,de;q=0.9"))

        val script = ShieldedBrowserScriptBuilder.buildHardeningScript(
            ianaTz = "Europe/Berlin",
            utcOffsetMinutes = 60,
            locale = "de-DE",
            config = VeilConfig(browserAntiFingerprint = true),
            sessionSeed = 42
        )
        assertTrue(script.contains("Europe/Berlin"))
        assertTrue(script.contains("return -60"))
        assertTrue(script.contains("Date.prototype.toString"))
        assertTrue(script.contains("RTCPeerConnection"))
        assertTrue(script.contains("hardwareConcurrency"))
        assertTrue(script.contains("WebGLRenderingContext"))
        assertTrue(script.contains("toDataURL"))
        assertTrue(script.contains("de-DE"))
    }

    @Test
    fun `update checker parses semver, verifies sha256, and checks release feed`() {
        assertTrue(UpdateChecker.isNewerVersion("v2.2.0", "2.1.0"))
        assertFalse(UpdateChecker.isNewerVersion("v2.1.0", "2.1.0"))

        val sample = File(tempFolder.root, "sample.bin")
        sample.writeText("veil", Charsets.UTF_8)
        val expected = java.security.MessageDigest.getInstance("SHA-256")
            .digest("veil".toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        assertTrue(UpdateChecker.verifyFileSha256(sample, expected))
        assertFalse(UpdateChecker.verifyFileSha256(sample, "0".repeat(64)))

        val server = MockWebServer()
        server.start()
        try {
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody("""{"tag_name":"v2.3.0","html_url":"https://github.com/SORUSH-arch/Veil/releases/tag/v2.3.0"}""")
            )
            val res = UpdateChecker.checkForUpdates(
                feedUrl = server.url("/latest").toString(),
                currentVersion = "2.1.0",
                allowInsecureForTest = true
            )
            assertTrue(res.updateAvailable)
            assertEquals("2.3.0", res.latestVersion)
            assertEquals("https://github.com/SORUSH-arch/Veil/releases/tag/v2.3.0", res.releaseUrl)
        } finally {
            server.shutdown()
        }
    }
}
