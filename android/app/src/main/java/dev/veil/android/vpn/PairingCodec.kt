package dev.veil.android.vpn

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.Base64

@Serializable
data class PairingBundle(
    val v: Int = 1,
    val email: String? = null,
    @SerialName("session_token") val sessionToken: String? = null,
    @SerialName("access_token") val accessToken: String? = null,
    @SerialName("access_expires_ms") val accessExpiresMs: Long? = null,
    @SerialName("bridge_url") val bridgeUrl: String? = null
)

/**
 * Cross-platform 1-click Desktop <-> Android VPN pairing bundle codec (`veil-pair:v1:...`).
 * Matches Python `core/vpn/pairing.py` byte-for-byte.
 */
object PairingCodec {
    const val PAIRING_PREFIX = "veil-pair:v1:"

    private val json = Json {
        encodeDefaults = false
        explicitNulls = false
        ignoreUnknownKeys = true
    }

    private fun isValidSessionHex(s: String): Boolean =
        s.length == 64 && s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

    private fun isValidJwt(s: String): Boolean =
        s.count { it == '.' } == 2 && s.length > 40 && s.none(Char::isWhitespace)

    fun encode(bundle: PairingBundle): String {
        val cleanEmail = bundle.email?.trim()?.takeIf(String::isNotEmpty)
        val cleanSession = bundle.sessionToken?.trim()?.lowercase()?.takeIf(String::isNotEmpty)
        if (cleanSession != null && !isValidSessionHex(cleanSession)) {
            throw IllegalArgumentException("Invalid Mozilla session_token in pairing bundle.")
        }
        val cleanAccess = bundle.accessToken?.trim()?.takeIf(String::isNotEmpty)
        if (cleanAccess != null && !isValidJwt(cleanAccess)) {
            throw IllegalArgumentException("Invalid Mozilla access_token in pairing bundle.")
        }
        val cleanExp = if (cleanAccess != null && (bundle.accessExpiresMs ?: 0L) > 0L) {
            bundle.accessExpiresMs
        } else null
        val cleanBridge = bundle.bridgeUrl?.trim()?.takeIf(String::isNotEmpty)?.let { raw ->
            BridgeWebSocketTunnel.parseBridgeUrl(raw)
                ?: throw IllegalArgumentException("Invalid Cloudflare Bridge URL in pairing bundle.")
        }
        if (cleanSession == null && cleanAccess == null && cleanBridge == null) {
            throw IllegalArgumentException("Pairing bundle must contain Mozilla credentials or a Bridge URL.")
        }

        val normalized = PairingBundle(
            v = 1,
            email = cleanEmail,
            sessionToken = cleanSession,
            accessToken = cleanAccess,
            accessExpiresMs = cleanExp,
            bridgeUrl = cleanBridge
        )
        // Always include "v":1 explicitly to match desktop format.
        val rawMap = buildString {
            append("""{"v":1""")
            val inner = json.encodeToString(normalized).removePrefix("{").removeSuffix("}")
            if (inner.isNotBlank()) {
                append(",")
                append(inner)
            }
            append("}")
        }
        val b64 = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(rawMap.toByteArray(Charsets.UTF_8))
        return "$PAIRING_PREFIX$b64"
    }

    fun decode(raw: String): PairingBundle {
        val cleaned = raw.filterNot(Char::isWhitespace)
        if (!cleaned.startsWith(PAIRING_PREFIX)) {
            throw IllegalArgumentException("Pairing code must start with '$PAIRING_PREFIX'.")
        }
        val b64Part = cleaned.removePrefix(PAIRING_PREFIX)
        if (b64Part.isEmpty()) {
            throw IllegalArgumentException("Pairing code payload is empty.")
        }
        val decodedBytes = try {
            Base64.getUrlDecoder().decode(b64Part)
        } catch (e: Throwable) {
            throw IllegalArgumentException("Corrupted or invalid pairing code.", e)
        }
        val parsed = try {
            json.decodeFromString<PairingBundle>(String(decodedBytes, Charsets.UTF_8))
        } catch (e: Throwable) {
            throw IllegalArgumentException("Corrupted or invalid pairing code.", e)
        }
        if (parsed.v != 1) {
            throw IllegalArgumentException("Unsupported pairing code version: ${parsed.v}")
        }

        val cleanEmail = parsed.email?.trim()?.takeIf(String::isNotEmpty)
        val cleanSession = parsed.sessionToken?.trim()?.lowercase()?.takeIf(String::isNotEmpty)
        if (cleanSession != null && !isValidSessionHex(cleanSession)) {
            throw IllegalArgumentException("Invalid session_token inside pairing code.")
        }
        val cleanAccess = parsed.accessToken?.trim()?.takeIf(String::isNotEmpty)
        if (cleanAccess != null && !isValidJwt(cleanAccess)) {
            throw IllegalArgumentException("Invalid access_token inside pairing code.")
        }
        val cleanExp = parsed.accessExpiresMs?.takeIf { it > 0L }
        val cleanBridge = parsed.bridgeUrl?.trim()?.takeIf(String::isNotEmpty)?.let { br ->
            BridgeWebSocketTunnel.parseBridgeUrl(br)
                ?: throw IllegalArgumentException("Invalid bridge_url inside pairing code.")
        }
        if (cleanSession == null && cleanAccess == null && cleanBridge == null) {
            throw IllegalArgumentException("Pairing code did not contain usable credentials or a Bridge URL.")
        }
        return PairingBundle(
            v = 1,
            email = cleanEmail,
            sessionToken = cleanSession,
            accessToken = cleanAccess,
            accessExpiresMs = cleanExp,
            bridgeUrl = cleanBridge
        )
    }
}
