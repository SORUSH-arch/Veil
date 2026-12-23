package dev.veil.android.core

import kotlinx.serialization.Serializable

enum class ShieldState {
    PROTECTED,
    PARTIAL,
    PAUSED,
    OFFLINE,
    UNPROTECTED
}

enum class PrivilegeTier(val label: String) {
    STANDARD("Standard (Non-Root)"),
    SHIZUKU("Shizuku (ADB Shell)"),
    ROOT("Root (su / Magisk)")
}

enum class PresetMode(val id: String, val label: String) {
    STANDARD("standard", "Standard"),
    STRICT("strict", "Strict"),
    CUSTOM("custom", "Custom");

    companion object {
        fun fromId(id: String): PresetMode =
            entries.firstOrNull { it.id.equals(id.trim(), ignoreCase = true) } ?: STANDARD
    }
}

@Serializable
data class ExitInfo(
    val ip: String,
    val countryCode: String,
    val countryName: String,
    val city: String,
    val ianaTz: String,
    val utcOffset: String,
    val lat: Double? = null,
    val lon: Double? = null,
    val isp: String = "",
    val provider: String = ""
)

data class ProviderHealth(
    val name: String,
    val inCooldown: Boolean,
    val cooldownRemainingSec: Double,
    val consecutiveFailures: Int,
    val lastError: String
)

enum class DiagnosticStatus {
    PASS,
    WARN,
    FAIL,
    INFO
}

data class DiagnosticCheck(
    val key: String,
    val title: String,
    val status: DiagnosticStatus,
    val summary: String,
    val detail: String,
    val fixAction: String? = null
)

data class DiagnosticsReport(
    val ranAtUtc: String,
    val overall: DiagnosticStatus,
    val checks: List<DiagnosticCheck>
)

enum class LayerHealthState {
    ACTIVE,
    OFF,
    DRIFTED,
    READ_ONLY
}

data class LayerPill(
    val key: String,
    val title: String,
    val state: LayerHealthState,
    val detail: String,
    val fixAction: String? = null
)

data class ActivityLogEntry(
    val timestampUtc: String,
    val level: String, // "INFO", "WARN", "ERROR"
    val category: String,
    val message: String
)

data class DnsQueryLogEntry(
    val timestampUtc: String,
    val domain: String,
    val queryType: String,
    val blocked: Boolean,
    val upstream: String
)

data class PrivacyHygieneSnapshot(
    val wifiScanAlwaysEnabled: Boolean? = null,
    val bleScanAlwaysEnabled: Boolean? = null,
    val privateDnsMode: String = "unknown",
    val privateDnsSpecifier: String = "",
    val alwaysOnVpnApp: String? = null,
    val alwaysOnVpnLockdown: Boolean? = null,
    val adbEnabled: Boolean? = null,
    val captivePortalMode: Int? = null
)

data class AndroidCapabilities(
    val privilegeTier: PrivilegeTier,
    val canAutoSyncTimezone: Boolean,
    val canToggleLocation: Boolean,
    val canConfigurePrivateDns: Boolean,
    val canToggleBackgroundScanning: Boolean,
    val canFlushDns: Boolean,
    val canEditSystemHosts: Boolean,
    val canEnforceIptablesKillSwitch: Boolean,
    val canEnforceIpv6Firewall: Boolean,
    val canEnforceWebRtcUdpBlock: Boolean,
    val canRunLocalDnsVpn: Boolean,
    val thirdPartyVpnActive: Boolean,
    val privateDnsMode: String,
    val privateDnsSpecifier: String
) {
    companion object {
        fun forTier(
            tier: PrivilegeTier,
            thirdPartyVpnActive: Boolean = false,
            privateDnsMode: String = "unknown",
            privateDnsSpecifier: String = ""
        ): AndroidCapabilities = when (tier) {
            PrivilegeTier.ROOT -> AndroidCapabilities(
                privilegeTier = tier,
                canAutoSyncTimezone = true,
                canToggleLocation = true,
                canConfigurePrivateDns = true,
                canToggleBackgroundScanning = true,
                canFlushDns = true,
                canEditSystemHosts = true,
                canEnforceIptablesKillSwitch = true,
                canEnforceIpv6Firewall = true,
                canEnforceWebRtcUdpBlock = true,
                canRunLocalDnsVpn = !thirdPartyVpnActive,
                thirdPartyVpnActive = thirdPartyVpnActive,
                privateDnsMode = privateDnsMode,
                privateDnsSpecifier = privateDnsSpecifier
            )
            PrivilegeTier.SHIZUKU -> AndroidCapabilities(
                privilegeTier = tier,
                canAutoSyncTimezone = true,
                canToggleLocation = true,
                canConfigurePrivateDns = true,
                canToggleBackgroundScanning = true,
                canFlushDns = false,
                canEditSystemHosts = false,
                canEnforceIptablesKillSwitch = false,
                canEnforceIpv6Firewall = false,
                canEnforceWebRtcUdpBlock = false,
                canRunLocalDnsVpn = !thirdPartyVpnActive,
                thirdPartyVpnActive = thirdPartyVpnActive,
                privateDnsMode = privateDnsMode,
                privateDnsSpecifier = privateDnsSpecifier
            )
            PrivilegeTier.STANDARD -> AndroidCapabilities(
                privilegeTier = tier,
                canAutoSyncTimezone = false,
                canToggleLocation = false,
                canConfigurePrivateDns = false,
                canToggleBackgroundScanning = false,
                canFlushDns = false,
                canEditSystemHosts = false,
                canEnforceIptablesKillSwitch = false,
                canEnforceIpv6Firewall = false,
                canEnforceWebRtcUdpBlock = false,
                canRunLocalDnsVpn = !thirdPartyVpnActive,
                thirdPartyVpnActive = thirdPartyVpnActive,
                privateDnsMode = privateDnsMode,
                privateDnsSpecifier = privateDnsSpecifier
            )
        }
    }
}

data class EnforcementStatus(
    val activeOsTz: String,
    val autoTimeZoneEnabled: Boolean?,
    val locationEnabled: Boolean?,
    val hostsBlockerActive: Boolean,
    val killSwitchActive: Boolean,
    val ipv6GuardActive: Boolean,
    val webrtcUdpBlocked: Boolean,
    val localDnsVpnActive: Boolean,
    val localDnsBlockedCount: Long,
    val thirdPartyVpnActive: Boolean,
    val activeVpnInterface: String?,
    val privateDnsMode: String,
    val privateDnsSpecifier: String,
    val pausedRemainingSec: Int,
    val privilegeTier: PrivilegeTier,
    val hygiene: PrivacyHygieneSnapshot? = null,
    val localDnsDohEnabled: Boolean = false
)
