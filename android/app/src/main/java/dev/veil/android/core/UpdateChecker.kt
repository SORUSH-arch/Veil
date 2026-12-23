package dev.veil.android.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.net.URI
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

data class UpdateCheckResult(
    val currentVersion: String,
    val latestVersion: String,
    val updateAvailable: Boolean,
    val releaseUrl: String
)

/**
 * Notify-only HTTPS GitHub release checker + SHA-256 verifier matching desktop core/updater.py.
 */
object UpdateChecker {
    const val APP_VERSION = "2.1.0"
    const val DEFAULT_UPDATE_FEED_URL =
        "https://api.github.com/repos/SORUSH-arch/Veil/releases/latest"
    const val RELEASES_PAGE_URL = "https://github.com/SORUSH-arch/Veil/releases"
    const val MAX_MANIFEST_BYTES = 65_536

    private val semverRegex = Regex("^v?(\\d+)\\.(\\d+)\\.(\\d+)(?:[-+].*)?$")

    fun parseSemver(tag: String): Triple<Int, Int, Int> {
        val m = semverRegex.matchEntire(tag.trim())
            ?: throw IllegalArgumentException("Invalid semantic version: '$tag'")
        return Triple(m.groupValues[1].toInt(), m.groupValues[2].toInt(), m.groupValues[3].toInt())
    }

    fun isNewerVersion(latest: String, current: String = APP_VERSION): Boolean {
        val (lMaj, lMin, lPat) = parseSemver(latest)
        val (cMaj, cMin, cPat) = parseSemver(current)
        if (lMaj != cMaj) return lMaj > cMaj
        if (lMin != cMin) return lMin > cMin
        return lPat > cPat
    }

    fun verifyFileSha256(file: File, expectedHex: String): Boolean {
        val expected = expectedHex.trim().lowercase()
        require(expected.length == 64 && expected.all { it in '0'..'9' || it in 'a'..'f' }) {
            "Expected SHA-256 must be a 64-character hex string"
        }
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(65_536)
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                md.update(buf, 0, read)
            }
        }
        val actual = md.digest().joinToString("") { "%02x".format(it) }
        return MessageDigest.isEqual(actual.toByteArray(), expected.toByteArray())
    }

    fun checkForUpdates(
        feedUrl: String = DEFAULT_UPDATE_FEED_URL,
        currentVersion: String = APP_VERSION,
        client: OkHttpClient = defaultClient(),
        allowInsecureForTest: Boolean = false
    ): UpdateCheckResult {
        val uri = URI(feedUrl.trim())
        if (!allowInsecureForTest) {
            require(uri.scheme.equals("https", ignoreCase = true) && !uri.host.isNullOrBlank()) {
                "Update feed URL must use https://: '$feedUrl'"
            }
        }
        val req = Request.Builder()
            .url(feedUrl.trim())
            .header("User-Agent", "Veil-Android/$currentVersion")
            .header("Accept", "application/json")
            .build()

        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw IllegalStateException("Update check HTTP ${resp.code}")
            }
            val bodyBytes = resp.body?.bytes() ?: throw IllegalStateException("Empty update body")
            if (bodyBytes.size > MAX_MANIFEST_BYTES) {
                throw IllegalStateException("Update manifest exceeds $MAX_MANIFEST_BYTES bytes")
            }
            val obj = Json.parseToJsonElement(bodyBytes.toString(Charsets.UTF_8)).jsonObject
            val latestTag = (obj["tag_name"] ?: obj["version"])?.jsonPrimitive?.content?.trim()
                ?: throw IllegalStateException("Update manifest missing tag_name/version")
            val rawUrl = (obj["html_url"] ?: obj["release_url"])?.jsonPrimitive?.content?.trim().orEmpty()
            val safeUrl = if (rawUrl.startsWith("https://")) rawUrl else RELEASES_PAGE_URL

            return UpdateCheckResult(
                currentVersion = currentVersion,
                latestVersion = latestTag.removePrefix("v"),
                updateAvailable = isNewerVersion(latestTag, currentVersion),
                releaseUrl = safeUrl
            )
        }
    }

    private fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()
}
