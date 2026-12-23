package dev.veil.android.vpn

import kotlinx.serialization.Serializable

val FREE_LOCATION_CODES: Set<String> = setOf("REC", "US", "DE", "JP", "AU", "AR", "ZA")

enum class VpnConnectionState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    ERROR
}

data class VpnServer(
    val hostname: String,
    val port: Int = 443,
    val quarantined: Boolean = false,
    val resolvedIp: String? = null,
    val viaBridge: String? = null,
    val city: String = "",
    val countryCode: String = ""
)

data class VpnLocation(
    val code: String,
    val name: String,
    val servers: List<VpnServer> = emptyList(),
    val free: Boolean = true,
    val rttMs: Int? = null,
    val reachable: Boolean? = null,
    val viaBridge: Boolean = false
)

data class ProxyPass(
    val token: String,
    val notBeforeMs: Long,
    val expiresAtMs: Long
) {
    fun shouldRotate(nowMs: Long = System.currentTimeMillis(), skewMs: Long = 120_000L): Boolean =
        nowMs >= (expiresAtMs - skewMs)
}

data class QuotaUsage(
    val remainingBytes: Long,
    val limitBytes: Long,
    val resetIso: String = ""
) {
    val usedBytes: Long get() = (limitBytes - remainingBytes).coerceAtLeast(0L)
    val usedFraction: Float
        get() = if (limitBytes <= 0L) 0f else (usedBytes.toFloat() / limitBytes.toFloat()).coerceIn(0f, 1f)
}

@Serializable
data class MozillaAccount(
    val email: String? = null,
    val uid: String? = null,
    val sessionToken: String? = null,
    val staticAccessToken: String? = null,
    val source: String = "webview",
    val verified: Boolean = true
) {
    val isAuthenticated: Boolean
        get() = !sessionToken.isNullOrBlank() || !staticAccessToken.isNullOrBlank()

    fun displayLabel(): String {
        if (!isAuthenticated) return "Not signed in"
        val who = email?.takeIf(String::isNotBlank) ?: uid?.takeIf(String::isNotBlank) ?: "Mozilla Account"
        return "$who ($source)"
    }
}

data class VpnRuntimeStatus(
    val state: VpnConnectionState = VpnConnectionState.DISCONNECTED,
    val locationCode: String = "fastest",
    val locationName: String = "Fastest Available",
    val serverHost: String = "",
    val exitIp: String = "",
    val rttMs: Int? = null,
    val proxyPort: Int = 0,
    val viaBridge: Boolean = false,
    val bytesUp: Long = 0L,
    val bytesDown: Long = 0L,
    val blockedTrackers: Long = 0L,
    val quota: QuotaUsage? = null,
    val accountLabel: String = "Not signed in",
    val authenticated: Boolean = false,
    val error: String = "",
    val engine: String = "warp_unlimited",
    val transportLabel: String = "",
    val unlimited: Boolean = false
)
