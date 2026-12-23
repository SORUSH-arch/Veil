package dev.veil.android.core

import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.util.concurrent.TimeUnit

data class BlocklistPreset(
    val id: String,
    val label: String,
    val url: String?
)

/**
 * Dynamic, thread-safe domain blocklist manager supporting built-in rules, downloadable
 * curated HTTPS lists (HaGeZi Light, StevenBlack, OISD Small), and user allow/block overrides.
 * Whitelist (`customAllowedDomains`) always takes precedence over blocklists.
 */
class BlocklistManager(private val cacheDir: File) {
    private val cacheFile = File(cacheDir, "veil_blocklist_cache.txt")

    private val builtInSet: Set<String> = TrackerBlocklist.TRACKER_DOMAINS.map { it.lowercase() }.toSet()

    @Volatile
    private var remoteDomains: Set<String> = emptySet()

    @Volatile
    private var customBlocked: Set<String> = emptySet()

    @Volatile
    private var customAllowed: Set<String> = emptySet()

    init {
        loadCachedRemote()
    }

    fun updateCustomRules(blocked: Collection<String>, allowed: Collection<String>) {
        customBlocked = blocked.mapNotNull { VeilConfig.sanitizeDomain(it) }.toSet()
        customAllowed = allowed.mapNotNull { VeilConfig.sanitizeDomain(it) }.toSet()
    }

    fun clearRemoteCache() {
        remoteDomains = emptySet()
        if (cacheFile.exists()) cacheFile.delete()
    }

    fun ruleCount(): Int = (builtInSet + remoteDomains + customBlocked - customAllowed).size

    fun isBlocked(rawHost: String?): Boolean {
        if (rawHost.isNullOrBlank()) return false
        val normalized = rawHost.trim().trimEnd('.').lowercase()
        if (normalized.isEmpty()) return false

        // Whitelist always overrides blocklist (exact or parent domain).
        if (matchesDomainSet(normalized, customAllowed)) return false

        if (matchesDomainSet(normalized, customBlocked)) return true
        if (matchesDomainSet(normalized, builtInSet)) return true
        if (remoteDomains.isNotEmpty() && matchesDomainSet(normalized, remoteDomains)) return true
        return false
    }

    fun downloadAndInstallPreset(
        presetId: String,
        client: OkHttpClient = defaultClient()
    ): Int {
        val preset = PRESETS.firstOrNull { it.id == presetId }
            ?: throw IllegalArgumentException("Unknown blocklist preset: '$presetId'")

        val url = preset.url
        if (url == null) {
            clearRemoteCache()
            return ruleCount()
        }
        require(url.startsWith("https://")) { "Blocklist URL must use HTTPS" }

        val req = Request.Builder()
            .url(url)
            .header("User-Agent", "Veil-Android/${UpdateChecker.APP_VERSION}")
            .build()

        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw IllegalStateException("Blocklist download HTTP ${resp.code}")
            }
            val body = resp.body ?: throw IllegalStateException("Empty blocklist response")
            val cl = resp.header("Content-Length")?.toLongOrNull()
            if (cl != null && cl > MAX_BLOCKLIST_BYTES) {
                throw IllegalStateException("Blocklist exceeds ${MAX_BLOCKLIST_BYTES / (1024 * 1024)} MB limit")
            }
            val bytes = readBounded(body.byteStream(), MAX_BLOCKLIST_BYTES)
            val parsed = parseBlocklistText(bytes.toString(Charsets.UTF_8))
            require(parsed.isNotEmpty()) { "Downloaded blocklist contained zero valid domains" }

            cacheDir.mkdirs()
            val tmp = File(cacheDir, ".veil_blocklist_cache.tmp")
            tmp.writeText(parsed.joinToString("\n") + "\n", Charsets.UTF_8)
            if (!tmp.renameTo(cacheFile)) {
                cacheFile.writeText(parsed.joinToString("\n") + "\n", Charsets.UTF_8)
                tmp.delete()
            }
            remoteDomains = parsed
            return ruleCount()
        }
    }

    private fun loadCachedRemote() {
        if (!cacheFile.isFile) return
        runCatching {
            if (cacheFile.length() <= MAX_BLOCKLIST_BYTES) {
                remoteDomains = parseBlocklistText(cacheFile.readText(Charsets.UTF_8))
            }
        }
    }

    companion object {
        const val MAX_BLOCKLIST_BYTES = 8 * 1024 * 1024 // 8 MB cap

        val PRESETS: List<BlocklistPreset> = listOf(
            BlocklistPreset("builtin", "Built-in (62)", null),
            BlocklistPreset(
                "hagezi_light",
                "HaGeZi Light",
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/light.txt"
            ),
            BlocklistPreset(
                "stevenblack",
                "StevenBlack",
                "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
            ),
            BlocklistPreset(
                "oisd_small",
                "OISD Small",
                "https://small.oisd.nl/domainswild"
            )
        )

        private val skipHostNames = setOf(
            "localhost", "localhost.localdomain", "local", "broadcasthost",
            "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
            "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0"
        )

        /**
         * Parses hosts files (`0.0.0.0 domain`), wildcard lists (`*.domain`), and plain domain lists.
         */
        fun parseBlocklistText(text: String): Set<String> {
            val out = HashSet<String>(1024)
            text.lineSequence().forEach { rawLine ->
                val noComment = rawLine.substringBefore('#').trim()
                if (noComment.isEmpty()) return@forEach
                val parts = noComment.split(Regex("\\s+"))
                val candidate = when {
                    parts.size >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1" || parts[0] == "::") ->
                        parts[1]
                    parts.size == 1 -> parts[0]
                    else -> return@forEach
                }
                val clean = candidate.removePrefix("*.").trimEnd('.').lowercase()
                if (clean.isEmpty() || clean in skipHostNames) return@forEach
                if (VeilConfig.isValidDomain(clean)) {
                    out.add(clean)
                }
            }
            return out
        }

        internal fun matchesDomainSet(normalized: String, set: Set<String>): Boolean {
            if (set.isEmpty()) return false
            if (normalized in set) return true
            var dotIdx = normalized.indexOf('.')
            while (dotIdx > 0 && dotIdx < normalized.length - 1) {
                val parent = normalized.substring(dotIdx + 1)
                if (parent in set) return true
                dotIdx = normalized.indexOf('.', dotIdx + 1)
            }
            return false
        }

        private fun readBounded(stream: java.io.InputStream, maxBytes: Int): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(16_384)
            var total = 0
            while (true) {
                val read = stream.read(buf)
                if (read <= 0) break
                total += read
                if (total > maxBytes) {
                    throw IllegalStateException("Blocklist download exceeded ${maxBytes / (1024 * 1024)} MB cap")
                }
                out.write(buf, 0, read)
            }
            return out.toByteArray()
        }

        private fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .followRedirects(true)
            .build()
    }
}
