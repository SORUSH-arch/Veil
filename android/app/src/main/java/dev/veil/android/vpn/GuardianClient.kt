package dev.veil.android.vpn

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.Dns
import okhttp3.Headers
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.Base64
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class GuardianException(
    message: String,
    val statusCode: Int? = null,
    val regionBlocked: Boolean = false
) : RuntimeException(message)

/**
 * Custom OkHttp DNS resolver appending Fastly 151.101.* anycast fallbacks for Mozilla domains.
 */
class FastlyFallbackDns(private val delegate: Dns = Dns.SYSTEM) : Dns {
    override fun lookup(hostname: String): List<InetAddress> {
        val base = delegate.lookup(hostname)
        if (!isMozillaHost(hostname)) return base
        val out = base.toMutableList()
        val seen = base.mapNotNull { it.hostAddress }.toMutableSet()
        for (addr in base) {
            if (addr is Inet4Address) {
                for (alt in fastlyFallbackIps(addr.hostAddress.orEmpty())) {
                    if (seen.add(alt)) {
                        runCatching { out.add(InetAddress.getByName(alt)) }
                    }
                }
            }
        }
        return out
    }

    companion object {
        private val prefixes = listOf("151.101.1.", "151.101.65.", "151.101.129.", "151.101.193.")
        private val mozillaSuffixes = listOf("firefox.com", "mozilla.org", "mozilla.com", "mozilla.net")

        fun isMozillaHost(host: String): Boolean {
            val low = host.trim().lowercase().trimEnd('.')
            return mozillaSuffixes.any { low == it || low.endsWith(".$it") }
        }

        fun fastlyFallbackIps(ip: String): List<String> {
            val clean = ip.trim()
            if (!clean.startsWith("146.75.") && !clean.startsWith("151.101.")) return emptyList()
            val last = clean.substringAfterLast('.', "")
            if (last.toIntOrNull() !in 0..255) return emptyList()
            return prefixes.map { "$it$last" }.filter { it != clean }
        }
    }
}

class GuardianClient(
    private val baseUrl: String = GUARDIAN_BASE_URL,
    private val serverListUrl: String = SERVERLIST_URL,
    private val cacheFile: File? = null,
    private val client: OkHttpClient = defaultClient()
) {
    @Volatile
    private var refusedPass: String? = null

    fun markPassRefused(token: String) {
        refusedPass = token
    }

    fun shouldRotate(pass: ProxyPass, nowMs: Long = System.currentTimeMillis()): Boolean =
        pass.token == refusedPass || pass.shouldRotate(nowMs)

    private fun clientFor(proxyPort: Int?): OkHttpClient {
        if (proxyPort == null || proxyPort <= 0) return client
        return client.newBuilder()
            .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", proxyPort)))
            .build()
    }

    fun fetchPass(
        accessToken: String,
        bridgeUrl: String? = null,
        proxyPort: Int? = null
    ): Pair<ProxyPass, QuotaUsage?> {
        val endpoint = "${baseUrl.trimEnd('/')}/api/v1/fpn/token"
        val req = Request.Builder()
            .url(endpoint)
            .header("Authorization", "Bearer $accessToken")
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .get()
            .build()

        var statusCode: Int? = null
        var rawBody = ""
        var usage: QuotaUsage? = null
        var lastError: Throwable? = null

        try {
            clientFor(proxyPort).newCall(req).execute().use { resp ->
                statusCode = resp.code
                usage = parseUsageHeaders(resp.headers)
                rawBody = resp.body?.string().orEmpty()
            }
        } catch (t: Throwable) {
            lastError = t
        }

        if ((statusCode == null || statusCode == 406 || statusCode == 451) && !bridgeUrl.isNullOrBlank()) {
            val brRes = runCatching {
                BridgeWebSocketTunnel.executeHttpsOverBridge(
                    bridgeUrl = bridgeUrl,
                    method = "GET",
                    url = endpoint,
                    headers = mapOf(
                        "Authorization" to "Bearer $accessToken",
                        "Accept" to "application/json"
                    )
                )
            }.getOrNull()
            if (brRes != null) {
                statusCode = brRes.statusCode
                usage = parseUsageHeaderMap(brRes.headers) ?: usage
                rawBody = String(brRes.body, Charsets.UTF_8)
            }
        }

        val code = statusCode ?: throw GuardianException(
            "Guardian unreachable: ${lastError?.message ?: "network error"}"
        )
        if (code !in 200..299) {
            throw GuardianException(
                statusMessage(code),
                statusCode = code,
                regionBlocked = (code == 451)
            )
        }
        val obj = Json.parseToJsonElement(rawBody).jsonObject
        val token = obj["token"]?.jsonPrimitive?.content?.trim()
            ?: throw GuardianException("Guardian response missing proxy pass token")
        val (nbfSec, expSec) = parseJwtTimes(token)
        val nowMs = System.currentTimeMillis()
        val lifetimeMs = ((expSec - nbfSec).coerceAtLeast(60L)) * 1000L
        return ProxyPass(token, nowMs, nowMs + lifetimeMs) to usage
    }

    fun fetchLocations(bridgeUrl: String? = null, proxyPort: Int? = null): List<VpnLocation> {
        val live = runCatching {
            val req = Request.Builder()
                .url(serverListUrl)
                .header("Accept", "application/json")
                .get()
                .build()
            clientFor(proxyPort).newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                resp.body?.string().orEmpty().takeIf { it.isNotBlank() }
            }
        }.getOrNull() ?: if (!bridgeUrl.isNullOrBlank()) {
            runCatching {
                val br = BridgeWebSocketTunnel.executeHttpsOverBridge(
                    bridgeUrl = bridgeUrl,
                    method = "GET",
                    url = serverListUrl,
                    headers = mapOf("Accept" to "application/json")
                )
                if (br.statusCode in 200..299) String(br.body, Charsets.UTF_8) else null
            }.getOrNull()
        } else null

        if (!live.isNullOrBlank()) {
            val parsed = parseServerListJson(live)
            if (parsed.isNotEmpty()) {
                cacheFile?.let { f ->
                    runCatching {
                        f.parentFile?.mkdirs()
                        f.writeText(live, Charsets.UTF_8)
                    }
                }
                return parsed
            }
        }

        val cached = cacheFile?.takeIf { it.isFile }?.let { f ->
            runCatching { parseServerListJson(f.readText(Charsets.UTF_8)) }.getOrNull()
        }
        if (!cached.isNullOrEmpty()) return cached
        return FALLBACK_LOCATIONS
    }

    suspend fun probeLocationsConcurrent(locations: List<VpnLocation>, timeoutMs: Int = 6000): List<VpnLocation> =
        coroutineScope {
            locations.map { loc ->
                async(Dispatchers.IO) {
                    val srv = loc.servers.firstOrNull() ?: return@async loc
                    val rtt = probeServerTlsRtt(srv, timeoutMs)
                    loc.copy(rttMs = rtt, reachable = (rtt != null))
                }
            }.awaitAll()
        }

    private fun probeServerTlsRtt(server: VpnServer, timeoutMs: Int): Int? = runCatching {
        val t0 = System.nanoTime()
        val targetAddr = server.resolvedIp?.let { InetAddress.getByName(it) }
            ?: InetAddress.getAllByName(server.hostname).firstOrNull { it is Inet4Address }
            ?: InetAddress.getByName(server.hostname)
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val sock = factory.createSocket() as SSLSocket
        sock.use { s ->
            val params = s.sslParameters
            params.serverNames = listOf(SNIHostName(server.hostname))
            s.sslParameters = params
            s.soTimeout = timeoutMs
            s.connect(InetSocketAddress(targetAddr, server.port), timeoutMs)
            s.startHandshake()
            ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)
        }
    }.getOrNull()

    companion object {
        const val GUARDIAN_BASE_URL = "https://vpn.mozilla.org"
        const val SERVERLIST_URL =
            "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"

        val FALLBACK_LOCATIONS: List<VpnLocation> = listOf(
            VpnLocation("REC", "Nearest Hub (Anycast)", listOf(VpnServer("p.m1.fastly-masque.net", 2499, countryCode = "REC")), free = true),
            VpnLocation("US", "United States", listOf(VpnServer("us.m1.fastly-masque.net", 2499, countryCode = "US")), free = true),
            VpnLocation("DE", "Germany", listOf(VpnServer("muc139.m1.fastly-masque.net", 2499, countryCode = "DE")), free = true),
            VpnLocation("JP", "Japan", listOf(VpnServer("rjtf770.m1.fastly-masque.net", 2499, countryCode = "JP")), free = true),
            VpnLocation("AU", "Australia", listOf(VpnServer("ysbk106.m1.fastly-masque.net", 2499, countryCode = "AU")), free = true),
            VpnLocation("AR", "Argentina", listOf(VpnServer("eze223.m1.fastly-masque.net", 2499, countryCode = "AR")), free = true),
            VpnLocation("ZA", "South Africa", listOf(VpnServer("faor73.m1.fastly-masque.net", 2499, countryCode = "ZA")), free = true)
        )

        fun parseJwtTimes(jwt: String): Pair<Long, Long> {
            val now = System.currentTimeMillis() / 1000L
            val parts = jwt.split('.')
            if (parts.size < 2) return now to (now + 600L)
            return runCatching {
                val decoded = Base64.getUrlDecoder().decode(parts[1])
                val obj = Json.parseToJsonElement(String(decoded, Charsets.UTF_8)).jsonObject
                val nbf = obj["nbf"]?.jsonPrimitive?.longOrNull ?: obj["iat"]?.jsonPrimitive?.longOrNull ?: now
                val exp = obj["exp"]?.jsonPrimitive?.longOrNull ?: (nbf + 600L)
                if (exp > nbf) nbf to exp else now to (now + 600L)
            }.getOrDefault(now to (now + 600L))
        }

        fun parseUsageHeaders(headers: Headers): QuotaUsage? {
            val rem = (headers["x-quota-remaining"] ?: headers["x-bandwidth-remaining"])?.trim()?.toLongOrNull()
            val lim = (headers["x-quota-limit"] ?: headers["x-bandwidth-limit"])?.trim()?.toLongOrNull()
            if (rem == null || lim == null || lim <= 0L) return null
            val reset = (headers["x-quota-reset"] ?: headers["x-bandwidth-reset"]).orEmpty().trim()
            return QuotaUsage(remainingBytes = rem.coerceIn(0L, lim), limitBytes = lim, resetIso = reset)
        }

        fun parseUsageHeaderMap(headers: Map<String, String>): QuotaUsage? {
            val rem = (headers["x-quota-remaining"] ?: headers["x-bandwidth-remaining"])?.trim()?.toLongOrNull()
            val lim = (headers["x-quota-limit"] ?: headers["x-bandwidth-limit"])?.trim()?.toLongOrNull()
            if (rem == null || lim == null || lim <= 0L) return null
            val reset = (headers["x-quota-reset"] ?: headers["x-bandwidth-reset"]).orEmpty().trim()
            return QuotaUsage(remainingBytes = rem.coerceIn(0L, lim), limitBytes = lim, resetIso = reset)
        }

        fun parseServerListJson(rawJson: String): List<VpnLocation> {
            val root = runCatching { Json.parseToJsonElement(rawJson).jsonObject }.getOrNull() ?: return emptyList()
            val data = root["data"]?.jsonArray ?: return emptyList()
            val byCode = linkedMapOf<String, Triple<String, MutableList<VpnServer>, Boolean>>()

            for (elem in data) {
                val rec = elem as? JsonObject ?: continue
                val code = (rec["code"] ?: rec["country_code"])?.jsonPrimitive?.content?.trim()?.uppercase()
                    ?.takeIf(String::isNotEmpty) ?: continue
                val name = if (code == "REC") "Nearest Hub (Anycast)"
                else (rec["name"] ?: rec["country"])?.jsonPrimitive?.content?.trim()?.ifEmpty { code } ?: code
                val locked = rec["locked"]?.jsonPrimitive?.booleanOrNull
                val isFree = if (code == "REC") true else if (locked != null) !locked else (code in FREE_LOCATION_CODES)

                val servers = mutableListOf<VpnServer>()
                rec["cities"]?.jsonArray?.forEach { cElem ->
                    val cObj = cElem as? JsonObject ?: return@forEach
                    val cityName = cObj["name"]?.jsonPrimitive?.content?.trim().orEmpty()
                    cObj["servers"]?.jsonArray?.forEach { sElem ->
                        parseServerEntry(sElem as? JsonObject, cityName, code)?.let(servers::add)
                    }
                }
                rec["servers"]?.jsonArray?.forEach { sElem ->
                    parseServerEntry(sElem as? JsonObject, "", code)?.let(servers::add)
                }
                if (servers.isEmpty()) continue
                val existing = byCode[code]
                if (existing != null) {
                    val seen = existing.second.map { it.hostname to it.port }.toMutableSet()
                    servers.filter { seen.add(it.hostname to it.port) }.forEach(existing.second::add)
                    if (isFree && !existing.third) {
                        byCode[code] = Triple(existing.first, existing.second, true)
                    }
                } else {
                    byCode[code] = Triple(name, servers, isFree)
                }
            }

            return byCode.map { (code, triple) ->
                val (name, list, isFree) = triple
                val usable = list.filterNot { it.quarantined }.ifEmpty { list }
                VpnLocation(
                    code = code,
                    name = name,
                    servers = usable,
                    free = isFree
                )
            }.sortedWith(compareBy<VpnLocation>({ if (it.code == "REC") 0 else if (it.free) 1 else 2 }, { it.name }))
        }

        private fun parseServerEntry(obj: JsonObject?, city: String, cc: String): VpnServer? {
            if (obj == null) return null
            val host = (obj["hostname"] ?: obj["host"])?.jsonPrimitive?.content?.trim()?.takeIf(String::isNotEmpty)
                ?: return null
            val port = obj["port"]?.jsonPrimitive?.intOrNull?.takeIf { it in 1..65535 } ?: 443
            val quarantined = obj["quarantined"]?.jsonPrimitive?.booleanOrNull ?: false
            return VpnServer(hostname = host, port = port, quarantined = quarantined, city = city, countryCode = cc)
        }

        private fun statusMessage(code: Int): String = when (code) {
            401 -> "Mozilla login rejected (token invalid or expired)"
            403 -> "Account not entitled to Firefox VPN"
            406 -> "Mozilla Guardian rejected the request (HTTP 406) — switch networks or configure a Cloudflare Bridge"
            429 -> "Monthly 50 GB free VPN quota exceeded"
            451 -> "Firefox VPN unavailable in this region — configure a Cloudflare Bridge"
            else -> "Guardian HTTP $code"
        }

        private fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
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
