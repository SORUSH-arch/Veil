package dev.veil.android.vpn

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.File
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class HawkCredentials(
    val tokenId: String,
    val macKey: ByteArray
)

@Serializable
data class CachedAccessToken(
    val token: String,
    val expiresAtMs: Long
) {
    fun isFresh(nowMs: Long = System.currentTimeMillis(), marginMs: Long = 300_000L): Boolean =
        (expiresAtMs - nowMs) > marginMs
}

@Serializable
private data class StoredAuthState(
    val account: MozillaAccount? = null,
    val tokens: Map<String, CachedAccessToken> = emptyMap()
)

class FxaAuthException(
    message: String,
    val errno: Int? = null,
    val statusCode: Int? = null
) : RuntimeException(message)

/**
 * Native Kotlin implementation of Mozilla FxA onepw HKDF-SHA256 + HAWK v1 OAuth exchange.
 */
class FxaAuthManager(
    private val storeFile: File,
    private val apiBase: String = FXA_API_BASE,
    private val client: OkHttpClient = defaultHttpClient()
) {
    private val json = Json {
        prettyPrint = true
        encodeDefaults = true
        ignoreUnknownKeys = true
    }

    private fun readStore(): StoredAuthState {
        if (!storeFile.isFile) return StoredAuthState()
        return runCatching {
            json.decodeFromString<StoredAuthState>(storeFile.readText(Charsets.UTF_8))
        }.getOrDefault(StoredAuthState())
    }

    private fun writeStore(state: StoredAuthState) {
        storeFile.parentFile?.mkdirs()
        val tmp = File(storeFile.parentFile, ".${storeFile.name}.tmp")
        tmp.writeText(json.encodeToString(state), Charsets.UTF_8)
        tmp.setReadable(false, false)
        tmp.setReadable(true, true)
        tmp.setWritable(false, false)
        tmp.setWritable(true, true)
        if (!tmp.renameTo(storeFile)) {
            storeFile.writeText(json.encodeToString(state), Charsets.UTF_8)
            tmp.delete()
        }
        storeFile.setReadable(false, false)
        storeFile.setReadable(true, true)
        storeFile.setWritable(false, false)
        storeFile.setWritable(true, true)
    }

    fun loadAccount(): MozillaAccount? = readStore().account?.takeIf { it.isAuthenticated }

    fun saveAccount(account: MozillaAccount?) {
        val cur = readStore()
        writeStore(cur.copy(account = account))
    }

    fun forgetCachedToken(sessionToken: String) {
        val cur = readStore()
        val key = cacheKey(sessionToken)
        writeStore(cur.copy(tokens = cur.tokens - key))
    }

    fun getAccessToken(account: MozillaAccount, forceRefresh: Boolean = false): CachedAccessToken {
        account.staticAccessToken?.takeIf(String::isNotBlank)?.let {
            return CachedAccessToken(it, System.currentTimeMillis() + TOKEN_TTL_SEC * 1000L)
        }
        val sessionToken = account.sessionToken?.takeIf(String::isNotBlank)
            ?: throw FxaAuthException("No Mozilla session token available. Sign in first.")

        val key = cacheKey(sessionToken)
        if (!forceRefresh) {
            readStore().tokens[key]?.takeIf { it.isFresh() }?.let { return it }
        }

        val fresh = exchangeSessionToken(sessionToken)
        val cur = readStore()
        val now = System.currentTimeMillis()
        val cleaned = cur.tokens.filterValues { it.expiresAtMs > now } + (key to fresh)
        writeStore(cur.copy(tokens = cleaned))
        return fresh
    }

    private fun exchangeSessionToken(sessionToken: String): CachedAccessToken {
        val creds = deriveSessionCredentials(sessionToken)
        val url = "${apiBase.trimEnd('/')}/oauth/token"
        val bodyStr = """{"client_id":"$FIREFOX_CLIENT_ID","grant_type":"fxa-credentials","scope":"$VPN_OAUTH_SCOPE","ttl":$TOKEN_TTL_SEC}"""
        val bodyBytes = bodyStr.toByteArray(Charsets.UTF_8)

        var tsOverride: Long? = null
        for (attempt in 0..1) {
            val hawk = buildHawkHeader(
                method = "POST",
                url = url,
                creds = creds,
                body = bodyBytes,
                contentType = "application/json",
                tsSec = tsOverride
            )
            val req = Request.Builder()
                .url(url)
                .header("Authorization", hawk)
                .header("Content-Type", "application/json")
                .post(bodyBytes.toRequestBody("application/json".toMediaType()))
                .build()

            var retryTs: Long? = null
            client.newCall(req).execute().use { resp ->
                val rawBody = resp.body?.string().orEmpty()
                val obj = runCatching { Json.parseToJsonElement(rawBody).jsonObject }.getOrNull()

                if (resp.isSuccessful) {
                    val access = obj?.get("access_token")?.jsonPrimitive?.content
                    if (!access.isNullOrBlank()) {
                        val ttl = obj["expires_in"]?.jsonPrimitive?.longOrNull ?: TOKEN_TTL_SEC
                        return CachedAccessToken(access, System.currentTimeMillis() + ttl.coerceAtLeast(60L) * 1000L)
                    }
                }
                val errno = obj?.get("errno")?.jsonPrimitive?.intOrNull
                val serverTime = obj?.get("serverTime")?.jsonPrimitive?.longOrNull
                if (errno == 111 && attempt == 0 && serverTime != null) {
                    retryTs = serverTime
                } else if (errno == 110) {
                    throw FxaAuthException("Mozilla session expired. Please sign in again.", errno = 110, statusCode = resp.code)
                } else if (resp.code == 406) {
                    throw FxaAuthException(
                        "Mozilla's edge rejected OAuth request (HTTP 406). Switch networks or configure a Cloudflare Bridge.",
                        errno = errno,
                        statusCode = 406
                    )
                } else {
                    val msg = obj?.get("message")?.jsonPrimitive?.content ?: "HTTP ${resp.code}"
                    throw FxaAuthException("Mozilla OAuth exchange failed ($msg)", errno = errno, statusCode = resp.code)
                }
            }
            if (retryTs != null) {
                tsOverride = retryTs
            }
        }
        throw FxaAuthException("Mozilla OAuth exchange failed after clock-skew retry")
    }

    companion object {
        const val FIREFOX_CLIENT_ID = "5882386c6d801776"
        const val FXA_API_BASE = "https://api.accounts.firefox.com/v1"
        const val VPN_OAUTH_SCOPE = "profile https://identity.mozilla.com/apps/vpn"
        const val TOKEN_TTL_SEC = 86_400L
        const val FIREFOX_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0"
        private val ONEPW_INFO = "identity.mozilla.com/picl/v1/sessionToken".toByteArray(Charsets.UTF_8)
        private val rng = SecureRandom()

        fun hkdfSha256(ikm: ByteArray, salt: ByteArray = ByteArray(0), info: ByteArray = ByteArray(0), length: Int = 64): ByteArray {
            val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
            val prk = hmacSha256(actualSalt, ikm)
            val out = ByteArray(length)
            var offset = 0
            var prev = ByteArray(0)
            var counter = 1
            while (offset < length) {
                val input = ByteArray(prev.size + info.size + 1)
                System.arraycopy(prev, 0, input, 0, prev.size)
                System.arraycopy(info, 0, input, prev.size, info.size)
                input[input.size - 1] = counter.toByte()
                prev = hmacSha256(prk, input)
                val take = minOf(prev.size, length - offset)
                System.arraycopy(prev, 0, out, offset, take)
                offset += take
                counter++
            }
            return out
        }

        fun deriveSessionCredentials(sessionTokenHex: String): HawkCredentials {
            val clean = sessionTokenHex.trim().lowercase()
            require(clean.length == 64 && clean.all { it in '0'..'9' || it in 'a'..'f' }) {
                "sessionToken must be a 64-character hex string"
            }
            val ikm = ByteArray(32) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
            val derived = hkdfSha256(ikm, info = ONEPW_INFO, length = 64)
            val idHex = derived.copyOfRange(0, 32).joinToString("") { "%02x".format(it) }
            val key = derived.copyOfRange(32, 64)
            return HawkCredentials(tokenId = idHex, macKey = key)
        }

        fun buildHawkHeader(
            method: String,
            url: String,
            creds: HawkCredentials,
            body: ByteArray? = null,
            contentType: String = "application/json",
            tsSec: Long? = null,
            nonce: String? = null
        ): String {
            val uri = URI(url)
            val host = (uri.host ?: "").lowercase()
            val port = if (uri.port > 0) uri.port else if (uri.scheme.equals("https", true)) 443 else 80
            val path = uri.rawPath.ifEmpty { "/" }
            val resource = if (!uri.rawQuery.isNullOrEmpty()) "$path?${uri.rawQuery}" else path
            val ts = tsSec ?: (System.currentTimeMillis() / 1000L)
            val useNonce = nonce ?: ByteArray(6).also { rng.nextBytes(it) }.joinToString("") { "%02x".format(it) }

            val payloadHash = if (body != null) {
                val ct = contentType.substringBefore(';').trim().lowercase()
                val md = MessageDigest.getInstance("SHA-256")
                md.update("hawk.1.payload\n$ct\n".toByteArray(Charsets.UTF_8))
                md.update(body)
                md.update("\n".toByteArray(Charsets.UTF_8))
                Base64.getEncoder().encodeToString(md.digest())
            } else {
                ""
            }

            val normalized = "hawk.1.header\n$ts\n$useNonce\n${method.uppercase()}\n$resource\n$host\n$port\n$payloadHash\n\n"
            val mac = Base64.getEncoder().encodeToString(hmacSha256(creds.macKey, normalized.toByteArray(Charsets.UTF_8)))
            val parts = mutableListOf(
                """id="${creds.tokenId}"""",
                """ts="$ts"""",
                """nonce="$useNonce""""
            )
            if (payloadHash.isNotEmpty()) parts.add("""hash="$payloadHash"""")
            parts.add("""mac="$mac"""")
            return "Hawk " + parts.joinToString(", ")
        }

        private fun hmacSha256(key: ByteArray, msg: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(msg)
        }

        private fun cacheKey(sessionToken: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(sessionToken.toByteArray(Charsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }.take(32)
        }

        private fun defaultHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .protocols(listOf(Protocol.HTTP_1_1))
            .connectTimeout(12, TimeUnit.SECONDS)
            .readTimeout(12, TimeUnit.SECONDS)
            .followRedirects(false)
            .dns(FastlyFallbackDns())
            .addNetworkInterceptor { chain ->
                chain.proceed(chain.request().newBuilder().removeHeader("User-Agent").build())
            }
            .build()
    }
}
