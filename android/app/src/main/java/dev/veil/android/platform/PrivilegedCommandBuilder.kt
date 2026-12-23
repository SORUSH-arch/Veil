package dev.veil.android.platform

import dev.veil.android.core.VeilConfig
import java.net.InetAddress
import java.time.ZoneId

/**
 * Pure, strictly validated shell command builders for Shizuku and Root enforcement.
 * Never flushes system iptables tables; all Veil rules are scoped to dedicated VEIL_* chains.
 */
object PrivilegedCommandBuilder {
    const val CHAIN_KILL_SWITCH = "VEIL_KS"
    const val CHAIN_IPV6_GUARD = "VEIL_V6"
    const val CHAIN_WEBRTC = "VEIL_WEBRTC"

    private val ifaceRegex = Regex("^[a-zA-Z0-9_.-]{1,15}$")
    private val validZones: Set<String> by lazy { ZoneId.getAvailableZoneIds() }

    private val PRIVATE_LAN_V4 = listOf(
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16"
    )
    private val PRIVATE_LAN_V6 = listOf(
        "fe80::/10",
        "fc00::/7"
    )

    fun validateIanaTimezone(ianaTz: String): String {
        val clean = ianaTz.trim()
        require(clean.isNotEmpty() && clean in validZones && !clean.contains('\'') && !clean.contains(';')) {
            "Invalid or unsafe IANA timezone: '$ianaTz'"
        }
        return clean
    }

    fun validateInterfaceName(iface: String): String {
        val clean = iface.trim()
        require(ifaceRegex.matches(clean)) { "Invalid network interface name: '$iface'" }
        return clean
    }

    fun validateHostname(host: String): String {
        val clean = host.trim().trimEnd('.').lowercase()
        require(VeilConfig.isValidDomain(clean)) {
            "Invalid or unsafe Private DNS hostname: '$host'"
        }
        return clean
    }

    private fun isValidIpLiteral(raw: String): Boolean {
        val clean = raw.trim()
        if (clean.isEmpty() || !clean.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == '.' || it == ':' }) {
            return false
        }
        return if (clean.contains('.')) {
            VeilConfig.isValidIpv4(clean)
        } else {
            clean.contains(':') && runCatching { InetAddress.getByName(clean).address.size == 16 }.getOrDefault(false)
        }
    }

    /**
     * Disables automatic network timezone and applies IANA timezone via Android's AlarmManager
     * binder call (`service call alarm 3 s16 <tz>`) with `cmd alarm set-timezone` fallback.
     */
    fun buildSyncTimezoneCommand(ianaTz: String): String {
        val tz = validateIanaTimezone(ianaTz)
        return listOf(
            "settings put global auto_time_zone 0",
            "(cmd alarm set-timezone '$tz' 2>/dev/null || service call alarm 3 s16 '$tz')",
            "(setprop persist.sys.timezone '$tz' 2>/dev/null || true)"
        ).joinToString(" && ")
    }

    fun buildRestoreTimezoneCommand(originalAutoTz: Boolean, originalTz: String?): String {
        val cmds = mutableListOf<String>()
        if (!originalTz.isNullOrBlank() && originalTz in validZones) {
            cmds.add("(cmd alarm set-timezone '$originalTz' 2>/dev/null || service call alarm 3 s16 '$originalTz')")
            cmds.add("(setprop persist.sys.timezone '$originalTz' 2>/dev/null || true)")
        }
        val autoVal = if (originalAutoTz) "1" else "0"
        cmds.add("settings put global auto_time_zone $autoVal")
        return cmds.joinToString(" && ")
    }

    fun buildSetLocationCommand(blockLocation: Boolean): String {
        val mode = if (blockLocation) "0" else "3"
        return "settings put secure location_mode $mode"
    }

    /**
     * Programmatically configures Android Private DNS (DNS-over-TLS) via Shizuku or Root.
     * Supports mode = "hostname" (requires valid DoT host), "opportunistic", or "off".
     */
    fun buildSetPrivateDnsCommand(mode: String, hostname: String? = null): String {
        return when (mode.trim().lowercase()) {
            "hostname" -> {
                val safeHost = validateHostname(
                    hostname ?: throw IllegalArgumentException("Hostname required when Private DNS mode is 'hostname'")
                )
                "settings put global private_dns_specifier '$safeHost' && settings put global private_dns_mode hostname"
            }
            "opportunistic", "automatic" -> "settings put global private_dns_mode opportunistic"
            "off" -> "settings put global private_dns_mode off"
            else -> throw IllegalArgumentException("Invalid Private DNS mode: '$mode'")
        }
    }

    /**
     * Disables or re-enables Android's background Wi-Fi and BLE scanning (location leak vector).
     */
    fun buildSetBackgroundScanningGuardCommand(block: Boolean): String {
        val v = if (block) "0" else "1"
        return "settings put global wifi_scan_always_enabled $v && settings put global ble_scan_always_enabled $v"
    }

    fun buildSetAlwaysOnVpnLockdownCommand(enabled: Boolean): String {
        val v = if (enabled) "1" else "0"
        return "settings put secure always_on_vpn_lockdown $v"
    }

    fun buildFlushDnsCommand(): String =
        "(ndc resolver flushdefaultif 2>/dev/null || ndc resolver clearnetdns 2>/dev/null || true)"

    /**
     * Reads restricted Android privacy settings in key=value lines via Shizuku or Root.
     */
    fun buildAuditSettingsCommand(): String = listOf(
        "echo always_on_vpn_app=\$(settings get secure always_on_vpn_app 2>/dev/null)",
        "echo always_on_vpn_lockdown=\$(settings get secure always_on_vpn_lockdown 2>/dev/null)",
        "echo wifi_scan_always_enabled=\$(settings get global wifi_scan_always_enabled 2>/dev/null)",
        "echo ble_scan_always_enabled=\$(settings get global ble_scan_always_enabled 2>/dev/null)",
        "echo private_dns_mode=\$(settings get global private_dns_mode 2>/dev/null)",
        "echo private_dns_specifier=\$(settings get global private_dns_specifier 2>/dev/null)",
        "echo adb_enabled=\$(settings get global adb_enabled 2>/dev/null)",
        "echo captive_portal_mode=\$(settings get global captive_portal_mode 2>/dev/null)"
    ).joinToString("; ")

    /**
     * Detects the active VPN owner package and its Linux UID so VEIL_KS exempts the VPN app's
     * outer encrypted packets from being blocked on physical interfaces.
     */
    fun buildDetectActiveVpnAppCommand(): String =
        "PKG=\$(settings get secure always_on_vpn_app 2>/dev/null); " +
            "if [ -z \"\$PKG\" ] || [ \"\$PKG\" = \"null\" ]; then " +
            "PKG=\$(dumpsys connectivity 2>/dev/null | grep -m1 'VPN' | sed -n 's/.*package=\\([a-zA-Z0-9._]*\\).*/\\1/p'); " +
            "fi; " +
            "if [ -n \"\$PKG\" ] && [ \"\$PKG\" != \"null\" ]; then " +
            "UID_VAL=\$(dumpsys package \"\$PKG\" 2>/dev/null | grep -m1 'userId=' | sed -n 's/.*userId=\\([0-9]*\\).*/\\1/p'); " +
            "echo \"\$PKG:\$UID_VAL\"; " +
            "fi"

    /**
     * Builds an isolated iptables/ip6tables kill switch chain (`VEIL_KS`) permitting loopback,
     * VPN tunnel interface, the VPN app's own UID & endpoint IPs (so outer tunnel handshakes
     * are never blocked!), DHCP/NDP, optional RFC1918 + custom LAN subnets, and rejecting leaks.
     */
    fun buildKillSwitchEnableCommand(
        vpnInterface: String,
        lanExclusion: Boolean = true,
        customLanCidrs: List<String> = emptyList(),
        vpnAppUid: Int? = null,
        vpnEndpointIps: List<String> = emptyList()
    ): String {
        val iface = validateInterfaceName(vpnInterface)
        if (vpnAppUid != null) {
            require(vpnAppUid >= 0) { "VPN app UID must be non-negative: $vpnAppUid" }
        }
        val validCustomV4 = customLanCidrs.filter { !it.contains(':') && VeilConfig.isValidCidr(it) }
        val validCustomV6 = customLanCidrs.filter { it.contains(':') && VeilConfig.isValidCidr(it) }
        val validEndpointsV4 = vpnEndpointIps.map { it.trim() }.filter { !it.contains(':') && isValidIpLiteral(it) }
        val validEndpointsV6 = vpnEndpointIps.map { it.trim() }.filter { it.contains(':') && isValidIpLiteral(it) }

        val lines = mutableListOf(
            // IPv4 chain setup (idempotent)
            "iptables -N $CHAIN_KILL_SWITCH 2>/dev/null || true",
            "iptables -F $CHAIN_KILL_SWITCH",
            "iptables -A $CHAIN_KILL_SWITCH -o lo -j ACCEPT",
            "iptables -A $CHAIN_KILL_SWITCH -o $iface -j ACCEPT",
            "iptables -A $CHAIN_KILL_SWITCH -p udp --dport 67:68 -j ACCEPT"
        )
        if (vpnAppUid != null) {
            lines.add("iptables -A $CHAIN_KILL_SWITCH -m owner --uid-owner $vpnAppUid -j ACCEPT")
        }
        for (ep in validEndpointsV4) {
            lines.add("iptables -A $CHAIN_KILL_SWITCH -d $ep -j ACCEPT")
        }
        if (lanExclusion) {
            for (cidr in PRIVATE_LAN_V4 + validCustomV4) {
                lines.add("iptables -A $CHAIN_KILL_SWITCH -d $cidr -j ACCEPT")
            }
        }
        lines.add("iptables -A $CHAIN_KILL_SWITCH -m state --state ESTABLISHED,RELATED -o $iface -j ACCEPT")
        lines.add("iptables -A $CHAIN_KILL_SWITCH -j REJECT --reject-with icmp-net-prohibited")
        lines.add("iptables -C OUTPUT -j $CHAIN_KILL_SWITCH 2>/dev/null || iptables -I OUTPUT 1 -j $CHAIN_KILL_SWITCH")

        // IPv6 chain setup
        lines.add("ip6tables -N $CHAIN_KILL_SWITCH 2>/dev/null || true")
        lines.add("ip6tables -F $CHAIN_KILL_SWITCH")
        lines.add("ip6tables -A $CHAIN_KILL_SWITCH -o lo -j ACCEPT")
        lines.add("ip6tables -A $CHAIN_KILL_SWITCH -o $iface -j ACCEPT")
        lines.add("ip6tables -A $CHAIN_KILL_SWITCH -p udp --dport 546:547 -j ACCEPT")
        lines.add("ip6tables -A $CHAIN_KILL_SWITCH -p icmpv6 -j ACCEPT")
        if (vpnAppUid != null) {
            lines.add("ip6tables -A $CHAIN_KILL_SWITCH -m owner --uid-owner $vpnAppUid -j ACCEPT")
        }
        for (ep in validEndpointsV6) {
            lines.add("ip6tables -A $CHAIN_KILL_SWITCH -d $ep -j ACCEPT")
        }
        if (lanExclusion) {
            for (cidr in PRIVATE_LAN_V6 + validCustomV6) {
                lines.add("ip6tables -A $CHAIN_KILL_SWITCH -d $cidr -j ACCEPT")
            }
        }
        lines.add("ip6tables -A $CHAIN_KILL_SWITCH -j REJECT --reject-with icmp6-adm-prohibited")
        lines.add("ip6tables -C OUTPUT -j $CHAIN_KILL_SWITCH 2>/dev/null || ip6tables -I OUTPUT 1 -j $CHAIN_KILL_SWITCH")

        return lines.joinToString(" && ")
    }

    fun buildKillSwitchDisableCommand(): String = listOf(
        "(iptables -D OUTPUT -j $CHAIN_KILL_SWITCH 2>/dev/null || true)",
        "(iptables -F $CHAIN_KILL_SWITCH 2>/dev/null || true)",
        "(iptables -X $CHAIN_KILL_SWITCH 2>/dev/null || true)",
        "(ip6tables -D OUTPUT -j $CHAIN_KILL_SWITCH 2>/dev/null || true)",
        "(ip6tables -F $CHAIN_KILL_SWITCH 2>/dev/null || true)",
        "(ip6tables -X $CHAIN_KILL_SWITCH 2>/dev/null || true)"
    ).joinToString(" && ")

    /**
     * Blocks global unicast IPv6 (`2000::/3`) outside loopback and the active VPN interface.
     */
    fun buildIpv6GuardEnableCommand(vpnInterface: String? = null): String {
        val lines = mutableListOf(
            "ip6tables -N $CHAIN_IPV6_GUARD 2>/dev/null || true",
            "ip6tables -F $CHAIN_IPV6_GUARD",
            "ip6tables -A $CHAIN_IPV6_GUARD -o lo -j ACCEPT"
        )
        if (!vpnInterface.isNullOrBlank()) {
            val iface = validateInterfaceName(vpnInterface)
            lines.add("ip6tables -A $CHAIN_IPV6_GUARD -o $iface -j ACCEPT")
        }
        lines.add("ip6tables -A $CHAIN_IPV6_GUARD -d 2000::/3 -j REJECT --reject-with icmp6-adm-prohibited")
        lines.add("ip6tables -C OUTPUT -j $CHAIN_IPV6_GUARD 2>/dev/null || ip6tables -I OUTPUT 1 -j $CHAIN_IPV6_GUARD")
        return lines.joinToString(" && ")
    }

    fun buildIpv6GuardDisableCommand(): String = listOf(
        "(ip6tables -D OUTPUT -j $CHAIN_IPV6_GUARD 2>/dev/null || true)",
        "(ip6tables -F $CHAIN_IPV6_GUARD 2>/dev/null || true)",
        "(ip6tables -X $CHAIN_IPV6_GUARD 2>/dev/null || true)"
    ).joinToString(" && ")

    /**
     * Blocks outbound STUN/TURN WebRTC leak ports (UDP 3478, 5349, 19302-19309) in VEIL_WEBRTC chain.
     */
    fun buildWebRtcUdpBlockEnableCommand(): String = listOf(
        "iptables -N $CHAIN_WEBRTC 2>/dev/null || true",
        "iptables -F $CHAIN_WEBRTC",
        "iptables -A $CHAIN_WEBRTC -p udp --dport 3478 -j REJECT",
        "iptables -A $CHAIN_WEBRTC -p udp --dport 5349 -j REJECT",
        "iptables -A $CHAIN_WEBRTC -p udp --dport 19302:19309 -j REJECT",
        "iptables -C OUTPUT -j $CHAIN_WEBRTC 2>/dev/null || iptables -I OUTPUT 1 -j $CHAIN_WEBRTC",
        "ip6tables -N $CHAIN_WEBRTC 2>/dev/null || true",
        "ip6tables -F $CHAIN_WEBRTC",
        "ip6tables -A $CHAIN_WEBRTC -p udp --dport 3478 -j REJECT",
        "ip6tables -A $CHAIN_WEBRTC -p udp --dport 5349 -j REJECT",
        "ip6tables -A $CHAIN_WEBRTC -p udp --dport 19302:19309 -j REJECT",
        "ip6tables -C OUTPUT -j $CHAIN_WEBRTC 2>/dev/null || ip6tables -I OUTPUT 1 -j $CHAIN_WEBRTC"
    ).joinToString(" && ")

    fun buildWebRtcUdpBlockDisableCommand(): String = listOf(
        "(iptables -D OUTPUT -j $CHAIN_WEBRTC 2>/dev/null || true)",
        "(iptables -F $CHAIN_WEBRTC 2>/dev/null || true)",
        "(iptables -X $CHAIN_WEBRTC 2>/dev/null || true)",
        "(ip6tables -D OUTPUT -j $CHAIN_WEBRTC 2>/dev/null || true)",
        "(ip6tables -F $CHAIN_WEBRTC 2>/dev/null || true)",
        "(ip6tables -X $CHAIN_WEBRTC 2>/dev/null || true)"
    ).joinToString(" && ")

    fun buildDetectHostsPathCommand(): String =
        "for p in /data/adb/modules/hosts/system/etc/hosts /data/adb/modules/bindhosts/system/etc/hosts /system/etc/hosts; do if [ -f \"\$p\" ]; then echo \"\$p\"; break; fi; done"
}
