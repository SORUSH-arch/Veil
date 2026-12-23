package dev.veil.android.vpn

import dev.veil.android.platform.PrivilegedCommandBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.nio.ByteBuffer

class DnsPacketAndCommandBuilderTest {

    private fun buildDnsQuestion(domain: String, qType: Int): ByteArray {
        val dnsOut = ByteArrayOutputStream()
        dnsOut.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in domain.split(".")) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            dnsOut.write(bytes.size)
            dnsOut.write(bytes)
        }
        dnsOut.write(0x00)
        dnsOut.write(byteArrayOf(((qType ushr 8) and 0xFF).toByte(), (qType and 0xFF).toByte()))
        dnsOut.write(byteArrayOf(0x00, 0x01))
        return dnsOut.toByteArray()
    }

    private fun buildIpv4UdpDnsQueryPacket(domain: String, qType: Int = DnsPacketHandler.TYPE_A): ByteArray {
        val dns = buildDnsQuestion(domain, qType)
        val udpLen = 8 + dns.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)
        val bb = ByteBuffer.wrap(pkt)
        bb.put(0x45.toByte())
        bb.put(0x00.toByte())
        bb.putShort(totalLen.toShort())
        bb.putShort(0.toShort())
        bb.putShort(0x4000.toShort())
        bb.put(64.toByte())
        bb.put(17.toByte())
        bb.putShort(0.toShort())
        bb.put(byteArrayOf(10, 215.toByte(), 173.toByte(), 1))
        bb.put(byteArrayOf(10, 215.toByte(), 173.toByte(), 2))
        bb.putShort(54321.toShort())
        bb.putShort(53.toShort())
        bb.putShort(udpLen.toShort())
        bb.putShort(0.toShort())
        bb.put(dns)
        return pkt
    }

    private fun buildIpv6UdpDnsQueryPacket(domain: String, qType: Int = DnsPacketHandler.TYPE_AAAA): ByteArray {
        val dns = buildDnsQuestion(domain, qType)
        val udpLen = 8 + dns.size
        val pkt = ByteArray(40 + udpLen)
        val bb = ByteBuffer.wrap(pkt)
        bb.putInt(0x60000000)
        bb.putShort(udpLen.toShort())
        bb.put(17.toByte()) // UDP
        bb.put(64.toByte())
        bb.put(InetAddress.getByName("fd66:7665:696c::1").address)
        bb.put(InetAddress.getByName("fd66:7665:696c::2").address)
        bb.putShort(55555.toShort())
        bb.putShort(53.toShort())
        bb.putShort(udpLen.toShort())
        bb.putShort(0.toShort())
        bb.put(dns)
        return pkt
    }

    @Test
    fun `parses IPv4 UDP DNS query and builds valid sinkhole response`() {
        val raw = buildIpv4UdpDnsQueryPacket("ad.doubleclick.net", DnsPacketHandler.TYPE_A)
        val parsed = DnsPacketHandler.parseUdpDns(raw)
        assertNotNull(parsed)
        assertEquals(4, parsed!!.ipVersion)
        assertEquals("ad.doubleclick.net", parsed.queryDomain)
        assertTrue(DnsPacketHandler.shouldBlockDomain(parsed.queryDomain))

        val sinkholeDns = DnsPacketHandler.buildSinkholeDnsResponse(parsed)
        assertEquals(0x12.toByte(), sinkholeDns[0])
        assertEquals(0x34.toByte(), sinkholeDns[1])
        assertEquals(0x81.toByte(), sinkholeDns[2])
        assertEquals(0x01.toByte(), sinkholeDns[7])
        assertEquals(0.toByte(), sinkholeDns[sinkholeDns.size - 1])

        val wrapped = DnsPacketHandler.wrapUdpDnsResponse(parsed, sinkholeDns)
        assertEquals(0, DnsPacketHandler.computeIpv4Checksum(wrapped, 0, 20))
        assertEquals(10.toByte(), wrapped[12])
        assertEquals(2.toByte(), wrapped[15])
        assertEquals(1.toByte(), wrapped[19])
    }

    @Test
    fun `parses IPv6 UDP DNS AAAA query and computes valid RFC 2460 UDP checksum`() {
        val raw = buildIpv6UdpDnsQueryPacket("doubleclick.net", DnsPacketHandler.TYPE_AAAA)
        val parsed = DnsPacketHandler.parseUdpDns(raw)
        assertNotNull(parsed)
        assertEquals(6, parsed!!.ipVersion)
        assertEquals("doubleclick.net", parsed.queryDomain)
        assertEquals("AAAA", parsed.queryTypeLabel)

        val sinkholeDns = DnsPacketHandler.buildSinkholeDnsResponse(parsed)
        val wrapped = DnsPacketHandler.wrapUdpDnsResponse(parsed, sinkholeDns)
        assertEquals(6, (wrapped[0].toInt() ushr 4) and 0x0F)
        assertEquals(17.toByte(), wrapped[6]) // Next Header UDP

        val src = wrapped.copyOfRange(8, 24)
        val dst = wrapped.copyOfRange(24, 40)
        val udpSeg = wrapped.copyOfRange(40, wrapped.size)
        // Non-zero checksum written into UDP header
        val writtenCsum = ((udpSeg[6].toInt() and 0xFF) shl 8) or (udpSeg[7].toInt() and 0xFF)
        assertTrue(writtenCsum != 0)
        // Recomputing over segment including checksum yields 0xFFFF (RFC 2460 complement zero)
        assertEquals(0xFFFF, DnsPacketHandler.computeIpv6UdpChecksum(src, dst, udpSeg))
    }

    @Test
    fun `privileged command builder scopes iptables chains, exempts VPN app UID and endpoints, preserves LAN`() {
        val ksCmd = PrivilegedCommandBuilder.buildKillSwitchEnableCommand(
            vpnInterface = "tun0",
            lanExclusion = true,
            customLanCidrs = listOf("192.168.50.0/24"),
            vpnAppUid = 10234,
            vpnEndpointIps = listOf("198.51.100.10", "2001:db8::10")
        )
        assertTrue(ksCmd.contains("VEIL_KS"))
        assertTrue(ksCmd.contains("-o lo -j ACCEPT"))
        assertTrue(ksCmd.contains("-o tun0 -j ACCEPT"))
        assertTrue(ksCmd.contains("iptables -A VEIL_KS -m owner --uid-owner 10234 -j ACCEPT"))
        assertTrue(ksCmd.contains("ip6tables -A VEIL_KS -m owner --uid-owner 10234 -j ACCEPT"))
        assertTrue(ksCmd.contains("iptables -A VEIL_KS -d 198.51.100.10 -j ACCEPT"))
        assertTrue(ksCmd.contains("ip6tables -A VEIL_KS -d 2001:db8::10 -j ACCEPT"))
        assertTrue(ksCmd.contains("10.0.0.0/8"))
        assertTrue(ksCmd.contains("192.168.50.0/24"))
        assertTrue(ksCmd.contains("fe80::/10"))
        assertFalse(ksCmd.contains("iptables -F OUTPUT"))
        assertFalse(ksCmd.contains("flush ruleset"))
    }

    @Test
    fun `private dns, background scanning, always-on lockdown, and dns flush commands build cleanly`() {
        val pdns = PrivilegedCommandBuilder.buildSetPrivateDnsCommand("hostname", "dns.adguard-dns.com")
        assertTrue(pdns.contains("private_dns_specifier 'dns.adguard-dns.com'"))
        assertTrue(pdns.contains("private_dns_mode hostname"))

        val bg = PrivilegedCommandBuilder.buildSetBackgroundScanningGuardCommand(true)
        assertTrue(bg.contains("wifi_scan_always_enabled 0"))
        assertTrue(bg.contains("ble_scan_always_enabled 0"))

        val lockdown = PrivilegedCommandBuilder.buildSetAlwaysOnVpnLockdownCommand(true)
        assertTrue(lockdown.contains("always_on_vpn_lockdown 1"))

        val flush = PrivilegedCommandBuilder.buildFlushDnsCommand()
        assertTrue(flush.contains("ndc resolver flushdefaultif"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun `rejects shell injection in Private DNS hostname`() {
        PrivilegedCommandBuilder.buildSetPrivateDnsCommand("hostname", "one.one.one.one; reboot")
    }

    @Test(expected = IllegalArgumentException::class)
    fun `rejects shell injection in timezone parameter`() {
        PrivilegedCommandBuilder.buildSyncTimezoneCommand("America/New_York; rm -rf /")
    }

    @Test(expected = IllegalArgumentException::class)
    fun `rejects unsafe interface name`() {
        PrivilegedCommandBuilder.buildKillSwitchEnableCommand("tun0; reboot")
    }
}
