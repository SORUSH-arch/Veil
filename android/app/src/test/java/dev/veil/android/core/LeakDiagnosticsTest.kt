package dev.veil.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.io.ByteArrayOutputStream

class LeakDiagnosticsTest {

    private val berlinExit = ExitInfo(
        ip = "198.51.100.5",
        countryCode = "DE",
        countryName = "Germany",
        city = "Frankfurt",
        ianaTz = "Europe/Berlin",
        utcOffset = "UTC+01:00",
        isp = "Mullvad VPN",
        provider = "get.geojs.io"
    )

    private fun baseStatus(hostsActive: Boolean = false, hygiene: PrivacyHygieneSnapshot? = null) = EnforcementStatus(
        activeOsTz = "Europe/Berlin",
        autoTimeZoneEnabled = false,
        locationEnabled = false,
        hostsBlockerActive = hostsActive,
        killSwitchActive = false,
        ipv6GuardActive = false,
        webrtcUdpBlocked = false,
        localDnsVpnActive = false,
        localDnsBlockedCount = 0,
        thirdPartyVpnActive = true,
        activeVpnInterface = "tun0",
        privateDnsMode = "hostname",
        privateDnsSpecifier = "one.one.one.one",
        pausedRemainingSec = 0,
        privilegeTier = PrivilegeTier.STANDARD,
        hygiene = hygiene
    )

    @Test
    fun `timezone parity passes for exact match and equivalent offset`() {
        val exact = LeakDiagnostics.checkTimezoneParity(berlinExit, "Europe/Berlin")
        assertEquals(DiagnosticStatus.PASS, exact.status)

        val equiv = LeakDiagnostics.checkTimezoneParity(berlinExit, "Europe/Paris")
        assertEquals(DiagnosticStatus.PASS, equiv.status)

        val mismatch = LeakDiagnostics.checkTimezoneParity(berlinExit, "America/New_York")
        assertEquals(DiagnosticStatus.FAIL, mismatch.status)
        assertEquals("sync_timezone", mismatch.fixAction)
    }

    @Test
    fun `dns check allows public privacy DNS without false leak alarm`() {
        val check = LeakDiagnostics.checkDnsResolvers(
            exitInfo = berlinExit,
            privateDnsMode = "hostname",
            probeFn = {
                listOf(
                    DnsResolverInfo("1.1.1.1", "US", "AS13335 Cloudflare, Inc.", 13335)
                )
            }
        )
        assertEquals(DiagnosticStatus.PASS, check.status)
    }

    @Test
    fun `dns check flags split-country residential ISP leak`() {
        val check = LeakDiagnostics.checkDnsResolvers(
            exitInfo = berlinExit,
            probeFn = {
                listOf(
                    DnsResolverInfo("198.51.100.99", "DE", "Mullvad VPN", 39351),
                    DnsResolverInfo("192.0.2.55", "US", "Comcast Cable", 7922)
                )
            }
        )
        assertEquals(DiagnosticStatus.FAIL, check.status)
        assertEquals("configure_private_dns", check.fixAction)
    }

    @Test
    fun `dns check returns warn when reflector is unreachable`() {
        val check = LeakDiagnostics.checkDnsResolvers(
            exitInfo = berlinExit,
            probeFn = { throw RuntimeException("timeout") }
        )
        assertEquals(DiagnosticStatus.WARN, check.status)
    }

    @Test
    fun `ipv6 check passes when blocked and fails when foreign IPv6 leaks`() {
        val blocked = LeakDiagnostics.checkIpv6Egress(berlinExit, probeFn = { null })
        assertEquals(DiagnosticStatus.PASS, blocked.status)

        val leak = LeakDiagnostics.checkIpv6Egress(
            berlinExit,
            probeFn = { Ipv6ProbeInfo("2001:db8::1", "US", "Residential ISP") }
        )
        assertEquals(DiagnosticStatus.FAIL, leak.status)
        assertEquals("enable_ipv6_guard", leak.fixAction)
    }

    @Test
    fun `stun parser decodes RFC 5389 XOR-MAPPED-ADDRESS IPv4 and detects leaks`() {
        val txId = ByteArray(12) { (it + 1).toByte() }
        val req = LeakDiagnostics.buildStunBindingRequest(txId)
        assertEquals(20, req.size)

        // Construct valid STUN Binding Success Response with XOR-MAPPED-ADDRESS for 203.0.113.9
        val magic = byteArrayOf(0x21, 0x12, 0xA4.toByte(), 0x42)
        val rawIp = byteArrayOf(203.toByte(), 0, 113, 9)
        val xorIp = ByteArray(4) { i -> (rawIp[i].toInt() xor magic[i].toInt()).toByte() }

        val resp = ByteArrayOutputStream()
        resp.write(byteArrayOf(0x01, 0x01, 0x00, 0x0C)) // Binding Success, attr len = 12
        resp.write(magic)
        resp.write(txId)
        resp.write(byteArrayOf(0x00, 0x20, 0x00, 0x08)) // XOR-MAPPED-ADDRESS, len 8
        resp.write(byteArrayOf(0x00, 0x01, 0x12, 0x34)) // family IPv4, xor-port
        resp.write(xorIp)

        val parsedIp = LeakDiagnostics.parseStunMappedAddress(resp.toByteArray(), txId)
        assertEquals("203.0.113.9", parsedIp)

        val leakCheck = LeakDiagnostics.checkStunWebRtcLeak(berlinExit, probeFn = { parsedIp })
        assertEquals(DiagnosticStatus.FAIL, leakCheck.status)
        assertEquals("enable_webrtc_block", leakCheck.fixAction)

        val safeCheck = LeakDiagnostics.checkStunWebRtcLeak(berlinExit, probeFn = { berlinExit.ip })
        assertEquals(DiagnosticStatus.PASS, safeCheck.status)

        val blockedCheck = LeakDiagnostics.checkStunWebRtcLeak(berlinExit, probeFn = { null })
        assertEquals(DiagnosticStatus.PASS, blockedCheck.status)
    }

    @Test
    fun `android hygiene audit flags background Wi-Fi scanning and passes when hardened`() {
        val weak = PrivacyHygieneSnapshot(
            wifiScanAlwaysEnabled = true,
            bleScanAlwaysEnabled = false,
            privateDnsMode = "off",
            privateDnsSpecifier = ""
        )
        val warnCheck = LeakDiagnostics.checkAndroidHygiene(weak, thirdPartyVpnActive = true)
        assertEquals(DiagnosticStatus.WARN, warnCheck.status)
        assertEquals("block_bg_scanning", warnCheck.fixAction)

        val hardened = PrivacyHygieneSnapshot(
            wifiScanAlwaysEnabled = false,
            bleScanAlwaysEnabled = false,
            privateDnsMode = "hostname",
            privateDnsSpecifier = "one.one.one.one",
            alwaysOnVpnApp = "net.mullvad.mullvadvpn",
            alwaysOnVpnLockdown = true
        )
        val passCheck = LeakDiagnostics.checkAndroidHygiene(hardened, thirdPartyVpnActive = true)
        assertEquals(DiagnosticStatus.PASS, passCheck.status)
    }

    @Test
    fun `local integrity detects tracker sinkhole drift`() {
        val ok = LeakDiagnostics.checkLocalIntegrity(
            baseStatus(hostsActive = true),
            resolveHostFn = { listOf("0.0.0.0") }
        )
        assertEquals(DiagnosticStatus.PASS, ok.status)

        val drifted = LeakDiagnostics.checkLocalIntegrity(
            baseStatus(hostsActive = true),
            resolveHostFn = { listOf("142.250.190.14") }
        )
        assertEquals(DiagnosticStatus.FAIL, drifted.status)
        assertNotNull(drifted.fixAction)
    }
}
