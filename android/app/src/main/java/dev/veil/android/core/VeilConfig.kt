package dev.veil.android.core

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.net.InetAddress

const val CONFIG_SCHEMA_VERSION = 1
val KNOWN_PROVIDERS: List<String> = listOf("geojs", "ipwho", "ipapi", "ipinfo")
val VALID_BLOCKLIST_PRESETS: Set<String> = setOf("builtin", "hagezi_light", "stevenblack", "oisd_small")
val VALID_VPN_ENGINES: Set<String> = setOf("warp_unlimited", "firefox_vpn")

@Serializable
data class VeilConfig(
    val schemaVersion: Int = CONFIG_SCHEMA_VERSION,
    val preset: String = PresetMode.STANDARD.id,
    val autoSyncTz: Boolean = false,
    val monitorOnBoot: Boolean = true,
    val monitorNotificationEnabled: Boolean = true,
    val alertNotificationsEnabled: Boolean = true,
    val useLookupProxy: Boolean = false,
    val proxyUrl: String = "",
    val browserAlignLocale: Boolean = true,
    val browserAlignTimezone: Boolean = true,
    val browserBlockWebRtc: Boolean = true,
    val browserBlockGeolocation: Boolean = true,
    val browserBlockTrackers: Boolean = true,
    val browserAntiFingerprint: Boolean = true,
    val browserGenericUserAgent: Boolean = true,
    val browserHttpsOnly: Boolean = true,
    val enableLocalDnsVpn: Boolean = false,
    val localDnsUseDoh: Boolean = true,
    val localDnsDohUrl: String = "https://1.1.1.1/dns-query",
    val upstreamDnsServer: String = "1.1.1.1",
    val localDnsBypassApps: List<String> = emptyList(),
    val customBlockedDomains: List<String> = emptyList(),
    val customAllowedDomains: List<String> = emptyList(),
    val activeBlocklistPreset: String = "builtin",
    val enableBackgroundScanGuard: Boolean = false,
    val preferredPrivateDnsHost: String = "one.one.one.one",
    val vpnAppUidOverride: Int? = null,
    val enableRootHostsBlocker: Boolean = false,
    val enableRootKillSwitch: Boolean = false,
    val enableRootIpv6Guard: Boolean = false,
    val enableRootWebRtcUdpBlock: Boolean = false,
    val enableLocationGuard: Boolean = false,
    val lanExclusion: Boolean = true,
    val customLanCidrs: List<String> = emptyList(),
    val providerOrder: List<String> = KNOWN_PROVIDERS,
    val vpnEngine: String = "warp_unlimited",
    val vpnWarpForceHttp2: Boolean = false,
    val vpnWarpEndpoint: String = "",
    val vpnLocation: String = "fastest",
    val vpnBridgeUrl: String = "",
    val vpnBlockTrackers: Boolean = true,
    val vpnBypassDomains: List<String> = emptyList()
) {
    fun validated(): VeilConfig {
        require(schemaVersion == CONFIG_SCHEMA_VERSION) {
            "Unsupported config schemaVersion: $schemaVersion (expected $CONFIG_SCHEMA_VERSION)"
        }
        val normalizedPreset = PresetMode.entries
            .firstOrNull { it.id == preset }
            ?.id
            ?: throw IllegalArgumentException("Invalid preset: $preset")

        val validCidrs = customLanCidrs.mapNotNull { raw ->
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return@mapNotNull null
            require(isValidCidr(trimmed)) { "Invalid CIDR entry: $trimmed" }
            trimmed
        }.distinct()

        require(providerOrder.isNotEmpty()) { "providerOrder cannot be empty" }
        val dedupedProviders = mutableListOf<String>()
        for (p in providerOrder) {
            require(p in KNOWN_PROVIDERS) { "Unknown IP provider: $p" }
            if (p !in dedupedProviders) dedupedProviders.add(p)
        }

        val cleanUpstreamDns = upstreamDnsServer.trim().ifEmpty { "1.1.1.1" }
        require(isValidIpv4(cleanUpstreamDns)) { "Upstream DNS must be a valid IPv4 address: $cleanUpstreamDns" }

        val cleanDohUrl = localDnsDohUrl.trim().ifEmpty { "https://1.1.1.1/dns-query" }
        require(cleanDohUrl.startsWith("https://") && cleanDohUrl.length > 10) {
            "DoH URL must start with https://: $cleanDohUrl"
        }

        val cleanProxy = proxyUrl.trim()
        if (cleanProxy.isNotEmpty()) {
            val lower = cleanProxy.lowercase()
            require(
                lower.startsWith("http://") ||
                    lower.startsWith("https://") ||
                    lower.startsWith("socks5://") ||
                    lower.startsWith("socks5h://")
            ) {
                "Proxy URL must start with http://, https://, socks5://, or socks5h://"
            }
        }

        val cleanBlocklistPreset = activeBlocklistPreset.trim().lowercase()
            .takeIf { it in VALID_BLOCKLIST_PRESETS } ?: "builtin"

        val cleanBlocked = customBlockedDomains.mapNotNull(::sanitizeDomain).distinct()
        val cleanAllowed = customAllowedDomains.mapNotNull(::sanitizeDomain).distinct()
        val cleanBypass = localDnsBypassApps.map { it.trim() }
            .filter { pkgRegex.matches(it) }
            .distinct()

        val cleanPrivateDns = preferredPrivateDnsHost.trim().lowercase().ifEmpty { "one.one.one.one" }
        require(isValidDomain(cleanPrivateDns)) { "Invalid Private DNS hostname: $cleanPrivateDns" }

        if (vpnAppUidOverride != null) {
            require(vpnAppUidOverride >= 0) { "VPN app UID override must be >= 0" }
        }

        val cleanVpnEngine = vpnEngine.trim().lowercase().takeIf { it in VALID_VPN_ENGINES } ?: "warp_unlimited"
        val cleanVpnWarpEndpoint = vpnWarpEndpoint.trim().take(128)
        val cleanVpnLoc = vpnLocation.trim().ifEmpty { "fastest" }
        val cleanVpnBridge = vpnBridgeUrl.trim()
        if (cleanVpnBridge.isNotEmpty()) {
            val lower = cleanVpnBridge.lowercase()
            require(lower.startsWith("https://") || lower.startsWith("wss://")) {
                "Cloudflare Bridge URL must start with https:// or wss://"
            }
        }
        val cleanVpnBypassDomains = vpnBypassDomains.mapNotNull(::sanitizeDomain).distinct()

        return copy(
            preset = normalizedPreset,
            customLanCidrs = validCidrs,
            providerOrder = dedupedProviders,
            upstreamDnsServer = cleanUpstreamDns,
            localDnsDohUrl = cleanDohUrl,
            proxyUrl = cleanProxy,
            activeBlocklistPreset = cleanBlocklistPreset,
            customBlockedDomains = cleanBlocked,
            customAllowedDomains = cleanAllowed,
            localDnsBypassApps = cleanBypass,
            preferredPrivateDnsHost = cleanPrivateDns,
            vpnEngine = cleanVpnEngine,
            vpnWarpEndpoint = cleanVpnWarpEndpoint,
            vpnLocation = cleanVpnLoc,
            vpnBridgeUrl = cleanVpnBridge,
            vpnBypassDomains = cleanVpnBypassDomains
        )
    }

    fun applyPreset(mode: PresetMode, tier: PrivilegeTier): VeilConfig = when (mode) {
        PresetMode.STANDARD -> copy(
            preset = PresetMode.STANDARD.id,
            autoSyncTz = tier != PrivilegeTier.STANDARD,
            browserAlignLocale = true,
            browserAlignTimezone = true,
            browserBlockWebRtc = true,
            browserBlockGeolocation = true,
            browserBlockTrackers = true,
            browserAntiFingerprint = true,
            browserHttpsOnly = true,
            localDnsUseDoh = true,
            enableBackgroundScanGuard = false,
            enableRootHostsBlocker = tier == PrivilegeTier.ROOT,
            enableRootKillSwitch = false,
            enableRootIpv6Guard = tier == PrivilegeTier.ROOT,
            enableRootWebRtcUdpBlock = false,
            enableLocationGuard = false
        )
        PresetMode.STRICT -> copy(
            preset = PresetMode.STRICT.id,
            autoSyncTz = tier != PrivilegeTier.STANDARD,
            browserAlignLocale = true,
            browserAlignTimezone = true,
            browserBlockWebRtc = true,
            browserBlockGeolocation = true,
            browserBlockTrackers = true,
            browserAntiFingerprint = true,
            browserGenericUserAgent = true,
            browserHttpsOnly = true,
            localDnsUseDoh = true,
            enableBackgroundScanGuard = tier != PrivilegeTier.STANDARD,
            enableRootHostsBlocker = tier == PrivilegeTier.ROOT,
            enableRootKillSwitch = tier == PrivilegeTier.ROOT,
            enableRootIpv6Guard = tier == PrivilegeTier.ROOT,
            enableRootWebRtcUdpBlock = tier == PrivilegeTier.ROOT,
            enableLocationGuard = tier != PrivilegeTier.STANDARD
        )
        PresetMode.CUSTOM -> copy(preset = PresetMode.CUSTOM.id)
    }

    companion object {
        private val ipv4Regex = Regex(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$"
        )
        private val domainRegex = Regex(
            "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$"
        )
        private val pkgRegex = Regex("^[a-zA-Z0-9_]+(\\.[a-zA-Z0-9_]+)+$")

        fun isValidIpv4(ip: String): Boolean = ipv4Regex.matches(ip.trim())

        fun isValidDomain(host: String): Boolean =
            host.length <= 253 && domainRegex.matches(host.trim().trimEnd('.').lowercase())

        fun sanitizeDomain(raw: String): String? {
            val cleaned = raw.trim().removePrefix("*.").trimEnd('.').lowercase()
            return if (cleaned.isNotEmpty() && isValidDomain(cleaned)) cleaned else null
        }

        fun isValidCidr(cidr: String): Boolean {
            val parts = cidr.split("/")
            if (parts.size != 2) return false
            val prefix = parts[1].toIntOrNull() ?: return false
            val host = parts[0].trim()
            return if (host.contains(':')) {
                if (prefix !in 0..128) return false
                runCatching { InetAddress.getByName(host).address.size == 16 }.getOrDefault(false)
            } else {
                prefix in 0..32 && isValidIpv4(host)
            }
        }
    }
}

class ConfigStore(private val file: File) {
    private val json = Json {
        prettyPrint = true
        encodeDefaults = true
        ignoreUnknownKeys = true
    }

    fun load(): VeilConfig {
        if (!file.isFile) return VeilConfig()
        val raw = file.readText(Charsets.UTF_8)
        return json.decodeFromString<VeilConfig>(raw).validated()
    }

    fun save(config: VeilConfig) {
        val valid = config.validated()
        writeAtomic(file, json.encodeToString(valid) + "\n")
    }

    fun exportJson(config: VeilConfig = load()): String =
        json.encodeToString(config.validated()) + "\n"

    fun importJson(raw: String): VeilConfig {
        val parsed = json.decodeFromString<VeilConfig>(raw).validated()
        save(parsed)
        return parsed
    }

    private fun writeAtomic(target: File, content: String) {
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, ".${target.name}.tmp")
        try {
            tmp.writeText(content, Charsets.UTF_8)
            if (!tmp.renameTo(target)) {
                target.writeText(content, Charsets.UTF_8)
                tmp.delete()
            }
        } catch (t: Throwable) {
            tmp.delete()
            throw t
        }
    }
}
