package dev.veil.android.vpn

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.ConnectionSpec
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.TlsVersion
import java.io.File
import java.net.InetSocketAddress
import java.net.Proxy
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
    private val client: OkHttpClient = defaultHttpClient(),
    private val webViewFallback: FxaPostTransport? = null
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

    fun putCachedToken(sessionToken: String, cached: CachedAccessToken) {
        val cur = readStore()
        val key = cacheKey(sessionToken)
        val now = System.currentTimeMillis()
        val cleaned = cur.tokens.filterValues { it.expiresAtMs > now } + (key to cached)
        writeStore(cur.copy(tokens = cleaned))
    }

    fun getAccessToken(
        account: MozillaAccount,
        forceRefresh: Boolean = false,
        bridgeUrl: String? = null,
        proxyPort: Int? = null
    ): CachedAccessToken {
        account.staticAccessToken?.takeIf(String::isNotBlank)?.let {
            return CachedAccessToken(it, System.currentTimeMillis() + TOKEN_TTL_SEC * 1000L)
        }
        val sessionToken = account.sessionToken?.takeIf(String::isNotBlank)
            ?: throw FxaAuthException("No Mozilla session token available. Sign in first.")

        val key = cacheKey(sessionToken)
        if (!forceRefresh) {
            readStore().tokens[key]?.takeIf { it.isFresh() }?.let { return it }
        }

        val fresh = exchangeSessionToken(sessionToken, bridgeUrl = bridgeUrl, proxyPort = proxyPort)
        val cur = readStore()
        val now = System.currentTimeMillis()
        val cleaned = cur.tokens.filterValues { it.expiresAtMs > now } + (key to fresh)
        writeStore(cur.copy(tokens = cleaned))
        return fresh
    }

    private fun clientFor(proxyPort: Int?): OkHttpClient {
        if (proxyPort == null || proxyPort <= 0) return client
        return client.newBuilder()
            .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", proxyPort)))
            .build()
    }

    private fun buildTls12Client(): OkHttpClient = OkHttpClient.Builder()
        .protocols(listOf(Protocol.HTTP_1_1))
        .connectionSpecs(
            listOf(
                ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
                    .tlsVersions(TlsVersion.TLS_1_2)
                    .build()
            )
        )
        .connectTimeout(12, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .followRedirects(false)
        .dns(FastlyFallbackDns())
        .build()

    private fun exchangeSessionToken(
        sessionToken: String,
        bridgeUrl: String? = null,
        proxyPort: Int? = null
    ): CachedAccessToken {
        val creds = deriveSessionCredentials(sessionToken)
        val url = "${apiBase.trimEnd('/')}/oauth/token"
        val bodyStr = """{"client_id":"$FIREFOX_CLIENT_ID","grant_type":"fxa-credentials","scope":"$VPN_OAUTH_SCOPE","ttl":$TOKEN_TTL_SEC}"""
        val bodyBytes = bodyStr.toByteArray(Charsets.UTF_8)
        val activeClient = clientFor(proxyPort)
        val viaProxy = proxyPort != null && proxyPort > 0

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

            val trace = mutableListOf<String>()
            var finalCode: Int? = null
            var finalBody = ""
            var finalVia = ""
            var lastThrowable: Throwable? = null

            // 1. Primary OkHttp HTTP/1.1 (direct or through active VPN proxy on renewals).
            try {
                activeClient.newCall(req).execute().use { resp ->
                    finalCode = resp.code
                    finalBody = resp.body?.string().orEmpty()
                    finalVia = resp.header("via").orEmpty()
                    trace.add("${if (viaProxy) "tunnel" else "direct"}=${resp.code}")
                }
            } catch (t: Throwable) {
                lastThrowable = t
                trace.add("${if (viaProxy) "tunnel" else "direct"}=err")
            }

            // 1b. Secondary TLSv1.2 + Veil/2.2.0 UA retry if Conscrypt TLS 1.3 hit HTTP 406.
            if (finalCode == 406 && !viaProxy && url.startsWith("https://", ignoreCase = true)) {
                val tls12Req = Request.Builder()
                    .url(url)
                    .header("Authorization", hawk)
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "Veil/2.2.0")
                    .header("Accept-Encoding", "identity")
                    .header("Connection", "close")
                    .post(bodyBytes.toRequestBody("application/json".toMediaType()))
                    .build()
                try {
                    buildTls12Client().newCall(tls12Req).execute().use { resp ->
                        trace.add("tls12=${resp.code}")
                        if (resp.code != 406) {
                            finalCode = resp.code
                            finalBody = resp.body?.string().orEmpty()
                            finalVia = resp.header("via").orEmpty()
                        }
                    }
                } catch (_: Throwable) {
                    trace.add("tls12=err")
                }
            }

            // 2. Genuine Chromium WebView fallback if Conscrypt OkHttp hit HTTP 406 or network error.
            val wvFallback = webViewFallback
            if ((finalCode == 406 || finalCode == null) && !viaProxy && wvFallback != null) {
                val wvRes = runCatching { wvFallback.invoke(url, hawk, bodyStr) }.getOrNull()
                if (wvRes != null) {
                    trace.add("webview=${wvRes.statusCode}")
                    val wvObj = runCatching { Json.parseToJsonElement(wvRes.body).jsonObject }.getOrNull()
                    if (wvRes.statusCode in 200..299 || wvObj?.get("errno") != null || finalCode == null) {
                        finalCode = wvRes.statusCode
                        finalBody = wvRes.body
                    }
                } else {
                    trace.add("webview=err")
                }
            }

            // 3. Cloudflare Worker Bridge fallback if configured and direct/WebView still blocked/406.
            if ((finalCode == 406 || finalCode == null) && !bridgeUrl.isNullOrBlank()) {
                val brRes = runCatching {
                    BridgeWebSocketTunnel.executeHttpsOverBridge(
                        bridgeUrl = bridgeUrl,
                        method = "POST",
                        url = url,
                        headers = mapOf(
                            "Authorization" to hawk,
                            "Content-Type" to "application/json"
                        ),
                        body = bodyBytes
                    )
                }.getOrNull()
                if (brRes != null) {
                    trace.add("bridge=${brRes.statusCode}")
                    finalCode = brRes.statusCode
                    finalBody = String(brRes.body, Charsets.UTF_8)
                    brRes.headers["via"]?.let { if (it.isNotBlank()) finalVia = it }
                } else {
                    trace.add("bridge=err")
                }
            }

            val statusCode = finalCode ?: throw FxaAuthException(
                "Mozilla OAuth unreachable (${trace.joinToString(", ")}): ${lastThrowable?.message ?: "network error"}"
            )
            val obj = runCatching { Json.parseToJsonElement(finalBody).jsonObject }.getOrNull()

            if (statusCode in 200..299) {
                val access = obj?.get("access_token")?.jsonPrimitive?.content
                if (!access.isNullOrBlank()) {
                    val ttl = obj["expires_in"]?.jsonPrimitive?.longOrNull ?: TOKEN_TTL_SEC
                    return CachedAccessToken(access, System.currentTimeMillis() + ttl.coerceAtLeast(60L) * 1000L)
                }
            }
            val errno = obj?.get("errno")?.jsonPrimitive?.intOrNull
            val serverTime = obj?.get("serverTime")?.jsonPrimitive?.longOrNull
            if (errno == 111 && attempt == 0 && serverTime != null) {
                tsOverride = serverTime
                continue
            } else if (errno == 110) {
                throw FxaAuthException("Mozilla session expired. Please sign in again.", errno = 110, statusCode = statusCode)
            } else if (statusCode == 406) {
                val viaSuffix = if (finalVia.isNotBlank()) ", via=$finalVia" else ""
                throw FxaAuthException(
                    "Mozilla's edge rejected OAuth (HTTP 406; ${trace.joinToString(", ")}$viaSuffix). " +
                        "Turn off any other VPN on this phone, switch Wi-Fi/mobile data, or configure a Cloudflare Bridge.",
                    errno = errno,
                    statusCode = 406
                )
            } else {
                val msg = obj?.get("message")?.jsonPrimitive?.content ?: "HTTP $statusCode"
                throw FxaAuthException(
                    "Mozilla OAuth exchange failed ($msg; ${trace.joinToString(", ")})",
                    errno = errno,
                    statusCode = statusCode
                )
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
