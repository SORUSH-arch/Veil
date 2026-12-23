package dev.veil.android.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI
import java.time.Instant
import java.time.ZoneId
import java.util.concurrent.TimeUnit
import kotlin.math.min
import kotlin.math.pow

/**
 * HTTPS-only resilient Exit IP detector with 429 cooldowns, exponential backoff,
 * Cloudflare fast-trace cache extension, and strict validation.
 * Direct Kotlin port of desktop Veil core/ip_detector.py.
 */
class ExitIpDetector(
    private val cacheTtlSec: Double = 90.0,
    private val timeoutMs: Long = 4_500L,
    private val traceTimeoutMs: Long = 2_500L,
    providerOrder: List<String> = KNOWN_PROVIDERS,
    private val clientFactory: (String?) -> OkHttpClient = { proxyUrl -> defaultClient(proxyUrl, timeoutMs) },
    private val clockSec: () -> Double = { System.nanoTime() / 1_000_000_000.0 },
    private val providerUrls: Map<String, String> = DEFAULT_PROVIDER_URLS,
    private val traceUrls: List<String> = DEFAULT_TRACE_URLS
) {
    var providerOrder: List<String> = providerOrder.ifEmpty { KNOWN_PROVIDERS }
        private set

    private data class CacheEntry(val info: ExitInfo, val cachedAtSec: Double)

    private val lock = Any()
    private val cache = mutableMapOf<Pair<String, String>, CacheEntry>()
    private val cooldownUntil = mutableMapOf<String, Double>()
    private val failures = mutableMapOf<String, Int>()
    private val lastErrors = mutableMapOf<String, String>()

    @Volatile
    var rateLimited: Boolean = false
        private set

    fun updateProviderOrder(order: List<String>) {
        synchronized(lock) {
            val valid = order.filter { it in KNOWN_PROVIDERS }.distinct()
            if (valid.isNotEmpty()) {
                providerOrder = valid
            }
        }
    }

    fun clearCache() {
        synchronized(lock) {
            cache.clear()
        }
    }

    fun providerHealth(): List<ProviderHealth> = synchronized(lock) {
        val now = clockSec()
        providerOrder.map { name ->
            val until = cooldownUntil[name] ?: 0.0
            val rem = (until - now).coerceAtLeast(0.0)
            ProviderHealth(
                name = name,
                inCooldown = rem > 0.0,
                cooldownRemainingSec = rem,
                consecutiveFailures = failures[name] ?: 0,
                lastError = lastErrors[name] ?: ""
            )
        }
    }

    fun detect(
        proxyUrl: String? = null,
        networkKey: String = "default",
        force: Boolean = false
    ): ExitInfo {
        val now = clockSec()
        val cacheKey = (proxyUrl.orEmpty()) to networkKey

        val cachedEntry = synchronized(lock) { cache[cacheKey] }
        if (!force && cachedEntry != null && (now - cachedEntry.cachedAtSec) < cacheTtlSec) {
            return cachedEntry.info
        }

        val client = clientFactory(proxyUrl)
        if (!force && cachedEntry != null) {
            val liveIp = checkIpOnly(client)
            if (liveIp != null && liveIp == cachedEntry.info.ip) {
                synchronized(lock) {
                    cache[cacheKey] = CacheEntry(cachedEntry.info, clockSec())
                }
                rateLimited = false
                return cachedEntry.info
            }
        }

        val orderSnapshot = synchronized(lock) { providerOrder.toList() }
        val candidates = orderSnapshot.filter { it in providerUrls }
        var ready = synchronized(lock) {
            candidates.filter { (cooldownUntil[it] ?: 0.0) <= now }
        }
        if (ready.isEmpty() && force) {
            ready = synchronized(lock) {
                candidates.sortedBy { cooldownUntil[it] ?: 0.0 }
            }
        }

        if (ready.isEmpty()) {
            rateLimited = true
            throw IllegalStateException("All IP providers are currently in cooldown; retry shortly.")
        }

        val errors = mutableListOf<String>()
        var saw429 = false

        for (name in ready) {
            try {
                val info = queryProvider(client, name)
                recordSuccess(name)
                synchronized(lock) {
                    cache[cacheKey] = CacheEntry(info, clockSec())
                }
                rateLimited = false
                return info
            } catch (exc: HttpStatusException) {
                val retryAfter = if (exc.code == 429) exc.retryAfterSec else null
                if (exc.code == 429) saw429 = true
                recordFailure(name, exc.message ?: "HTTP ${exc.code}", retryAfter)
                errors.add("$name: HTTP ${exc.code}")
            } catch (exc: Exception) {
                recordFailure(name, exc.message ?: exc.javaClass.simpleName, null)
                errors.add("$name: ${exc.message ?: exc.javaClass.simpleName}")
            }
        }

        rateLimited = saw429
        throw IllegalStateException("All IP providers failed: " + errors.joinToString(" | "))
    }

    private fun recordSuccess(name: String) = synchronized(lock) {
        failures[name] = 0
        cooldownUntil.remove(name)
        lastErrors.remove(name)
    }

    private fun recordFailure(name: String, err: String, retryAfterSec: Double?) = synchronized(lock) {
        val count = (failures[name] ?: 0) + 1
        failures[name] = count
        lastErrors[name] = err
        val delay = retryAfterSec
            ?: min(BASE_COOLDOWN_SEC * 2.0.pow((count - 1).toDouble()), MAX_COOLDOWN_SEC)
        cooldownUntil[name] = clockSec() + delay
    }

    private fun checkIpOnly(client: OkHttpClient): String? {
        val traceClient = client.newBuilder()
            .connectTimeout(traceTimeoutMs, TimeUnit.MILLISECONDS)
            .readTimeout(traceTimeoutMs, TimeUnit.MILLISECONDS)
            .build()

        for (url in traceUrls) {
            try {
                val req = Request.Builder()
                    .url(url)
                    .header("User-Agent", "Veil-Android/${UpdateChecker.APP_VERSION}")
                    .build()
                traceClient.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return@use
                    val body = readBoundedBytes(resp).toString(Charsets.UTF_8)
                    for (line in body.lineSequence()) {
                        if (line.startsWith("ip=")) {
                            return validateIp(line.substringAfter("ip="))
                        }
                    }
                }
            } catch (_: Exception) {
                // Fall through to next trace endpoint.
            }
        }
        return null
    }

    private fun queryProvider(client: OkHttpClient, name: String): ExitInfo {
        val url = providerUrls[name] ?: throw IllegalArgumentException("Unknown provider: $name")
        val req = Request.Builder()
            .url(url)
            .header("User-Agent", "Veil-Android/${UpdateChecker.APP_VERSION}")
            .header("Accept", "application/json")
            .build()

        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw HttpStatusException(resp.code, parseRetryAfter(resp.header("Retry-After")))
            }
            val raw = readBoundedBytes(resp).toString(Charsets.UTF_8)
            val obj = Json.parseToJsonElement(raw).jsonObject
            return when (name) {
                "geojs" -> parseGeoJs(obj)
                "ipwho" -> parseIpWho(obj)
                "ipapi" -> parseIpApi(obj)
                "ipinfo" -> parseIpInfo(obj)
                else -> throw IllegalArgumentException("Unsupported provider: $name")
            }
        }
    }

    private fun parseGeoJs(d: JsonObject): ExitInfo {
        val iana = validateIanaTz(d.str("timezone"))
        return ExitInfo(
            ip = validateIp(d.str("ip")),
            countryCode = validateCountryCode(d.str("country_code")),
            countryName = cleanStr(d.str("country")),
            city = cleanStr(d.str("city")),
            ianaTz = iana,
            utcOffset = offsetFromIana(iana),
            lat = parseFiniteCoord(d["latitude"], -90.0, 90.0),
            lon = parseFiniteCoord(d["longitude"], -180.0, 180.0),
            isp = cleanStr(d.str("organization_name") ?: d.str("organization")),
            provider = "get.geojs.io"
        )
    }

    private fun parseIpWho(d: JsonObject): ExitInfo {
        val ok = d["success"]?.jsonPrimitive?.booleanOrNull ?: false
        if (!ok) {
            throw IllegalArgumentException(cleanStr(d.str("message")).ifEmpty { "unsuccessful lookup" })
        }
        val tzObj = d["timezone"] as? JsonObject
        val connObj = d["connection"] as? JsonObject
        val iana = validateIanaTz(tzObj?.str("id"))
        val utcRaw = cleanStr(tzObj?.str("utc"), maxLen = 16)
        return ExitInfo(
            ip = validateIp(d.str("ip")),
            countryCode = validateCountryCode(d.str("country_code")),
            countryName = cleanStr(d.str("country")),
            city = cleanStr(d.str("city")),
            ianaTz = iana,
            utcOffset = utcRaw.ifEmpty { offsetFromIana(iana) },
            lat = parseFiniteCoord(d["latitude"], -90.0, 90.0),
            lon = parseFiniteCoord(d["longitude"], -180.0, 180.0),
            isp = cleanStr(connObj?.str("isp") ?: connObj?.str("org")),
            provider = "ipwho.is"
        )
    }

    private fun parseIpApi(d: JsonObject): ExitInfo {
        if (d["error"]?.jsonPrimitive?.booleanOrNull == true) {
            throw IllegalArgumentException(cleanStr(d.str("reason")).ifEmpty { "ipapi error" })
        }
        val iana = validateIanaTz(d.str("timezone"))
        val rawOffset = cleanStr(d.str("utc_offset"), maxLen = 16)
        val utcOffset = if (rawOffset.length == 5 && (rawOffset[0] == '+' || rawOffset[0] == '-')) {
            "UTC${rawOffset.substring(0, 3)}:${rawOffset.substring(3)}"
        } else {
            offsetFromIana(iana)
        }
        return ExitInfo(
            ip = validateIp(d.str("ip")),
            countryCode = validateCountryCode(d.str("country_code")),
            countryName = cleanStr(d.str("country_name")),
            city = cleanStr(d.str("city")),
            ianaTz = iana,
            utcOffset = utcOffset,
            lat = parseFiniteCoord(d["latitude"], -90.0, 90.0),
            lon = parseFiniteCoord(d["longitude"], -180.0, 180.0),
            isp = cleanStr(d.str("org")),
            provider = "ipapi.co"
        )
    }

    private fun parseIpInfo(d: JsonObject): ExitInfo {
        val iana = validateIanaTz(d.str("timezone"))
        var lat: Double? = null
        var lon: Double? = null
        val locRaw = d.str("loc")
        if (locRaw != null && locRaw.contains(',')) {
            val parts = locRaw.split(',', limit = 2)
            lat = parseFiniteCoordStr(parts[0], -90.0, 90.0)
            lon = parseFiniteCoordStr(parts[1], -180.0, 180.0)
        }
        val cc = validateCountryCode(d.str("country"))
        return ExitInfo(
            ip = validateIp(d.str("ip")),
            countryCode = cc,
            countryName = cc,
            city = cleanStr(d.str("city")),
            ianaTz = iana,
            utcOffset = offsetFromIana(iana),
            lat = lat,
            lon = lon,
            isp = cleanStr(d.str("org")),
            provider = "ipinfo.io"
        )
    }

    private class HttpStatusException(val code: Int, val retryAfterSec: Double?) :
        IOException("HTTP $code")

    companion object {
        const val MAX_RESPONSE_BYTES = 65_536
        const val BASE_COOLDOWN_SEC = 30.0
        const val MAX_COOLDOWN_SEC = 300.0
        const val MAX_RETRY_AFTER_SEC = 600.0

        val DEFAULT_PROVIDER_URLS: Map<String, String> = mapOf(
            "geojs" to "https://get.geojs.io/v1/ip/geo.json",
            "ipwho" to "https://ipwho.is/",
            "ipapi" to "https://ipapi.co/json/",
            "ipinfo" to "https://ipinfo.io/json"
        )

        val DEFAULT_TRACE_URLS: List<String> = listOf(
            "https://1.1.1.1/cdn-cgi/trace",
            "https://cloudflare.com/cdn-cgi/trace"
        )

        private val validIanaZones: Set<String> by lazy { ZoneId.getAvailableZoneIds() }

        fun defaultClient(proxyUrl: String?, timeoutMs: Long = 4_500L): OkHttpClient {
            val builder = OkHttpClient.Builder()
                .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .writeTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .followRedirects(false)
                .followSslRedirects(false)

            parseProxy(proxyUrl)?.let { builder.proxy(it) }
            return builder.build()
        }

        fun parseProxy(rawUrl: String?): Proxy? {
            if (rawUrl.isNullOrBlank()) return null
            val uri = URI(rawUrl.trim())
            val host = uri.host ?: return null
            val port = if (uri.port > 0) uri.port else when (uri.scheme?.lowercase()) {
                "socks5", "socks5h", "socks" -> 1080
                "https" -> 443
                else -> 8080
            }
            val type = when (uri.scheme?.lowercase()) {
                "socks5", "socks5h", "socks" -> Proxy.Type.SOCKS
                "http", "https" -> Proxy.Type.HTTP
                else -> return null
            }
            return Proxy(type, InetSocketAddress.createUnresolved(host, port))
        }

        internal fun cleanStr(value: String?, maxLen: Int = 128): String {
            if (value == null) return ""
            val filtered = buildString {
                for (ch in value) {
                    if (ch.code >= 32 && ch.code != 0x7f) append(ch)
                }
            }.trim()
            return if (filtered.length > maxLen) filtered.substring(0, maxLen) else filtered
        }

        internal fun validateIp(rawIp: String?): String {
            val ip = rawIp?.trim() ?: throw IllegalArgumentException("Missing IP address")
            require(ip.isNotEmpty() && ip.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == '.' || it == ':' }) {
                "Invalid IP address format: '$ip'"
            }
            // Validate strictly without triggering DNS resolution.
            if (ip.contains('.')) {
                require(VeilConfig.isValidIpv4(ip)) { "Invalid IPv4 address: '$ip'" }
            } else {
                require(ip.contains(':')) { "Invalid IP address: '$ip'" }
                InetAddress.getByName(ip)
            }
            return ip
        }

        internal fun validateCountryCode(rawCc: String?): String {
            val cc = cleanStr(rawCc, maxLen = 8).uppercase()
            return if (cc.length == 2 && cc.all { it in 'A'..'Z' }) cc else ""
        }

        internal fun validateIanaTz(rawTz: String?): String {
            val tz = cleanStr(rawTz, maxLen = 64)
            require(tz.isNotEmpty() && tz in validIanaZones) {
                "Missing or invalid IANA timezone: '$rawTz'"
            }
            return tz
        }

        fun offsetFromIana(ianaTz: String): String {
            if (ianaTz.isBlank()) return ""
            return runCatching {
                val secs = ZoneId.of(ianaTz).rules.getOffset(Instant.now()).totalSeconds
                offsetFromSeconds(secs)
            }.getOrDefault("")
        }

        fun offsetFromSeconds(seconds: Int): String {
            val sign = if (seconds >= 0) "+" else "-"
            val totalMins = kotlin.math.abs(seconds) / 60
            val hh = totalMins / 60
            val mm = totalMins % 60
            return "UTC%s%02d:%02d".format(sign, hh, mm)
        }

        private fun parseFiniteCoord(elem: JsonElement?, minVal: Double, maxVal: Double): Double? {
            val prim = elem?.jsonPrimitive ?: return null
            if (prim.booleanOrNull != null) return null
            val num = prim.doubleOrNull ?: prim.content.toDoubleOrNull() ?: return null
            return if (num.isFinite() && num in minVal..maxVal) num else null
        }

        private fun parseFiniteCoordStr(raw: String, minVal: Double, maxVal: Double): Double? {
            val num = raw.trim().toDoubleOrNull() ?: return null
            return if (num.isFinite() && num in minVal..maxVal) num else null
        }

        private fun parseRetryAfter(raw: String?): Double? {
            val sec = raw?.trim()?.toDoubleOrNull() ?: return null
            return if (sec.isFinite() && sec > 0.0) min(sec, MAX_RETRY_AFTER_SEC) else null
        }

        private fun readBoundedBytes(resp: Response): ByteArray {
            val cl = resp.header("Content-Length")?.toLongOrNull()
            if (cl != null && cl > MAX_RESPONSE_BYTES) {
                throw IllegalStateException("Response Content-Length exceeds $MAX_RESPONSE_BYTES bytes")
            }
            val bytes = resp.body?.bytes() ?: ByteArray(0)
            if (bytes.size > MAX_RESPONSE_BYTES) {
                throw IllegalStateException("Response body exceeds $MAX_RESPONSE_BYTES bytes")
            }
            return bytes
        }

        private fun JsonObject.str(key: String): String? {
            val el = this[key] ?: return null
            val prim = runCatching { el.jsonPrimitive }.getOrNull() ?: return null
            return if (prim.isString) prim.content else prim.content.takeIf { it != "null" }
        }
    }
}
