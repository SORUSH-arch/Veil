package dev.veil.android.core

/**
 * Shared tracker blocklist and marker-delimited hosts builder matching desktop core/hosts_common.py.
 */
object TrackerBlocklist {
    const val LEGACY_START_MARKER = "# >>> VEIL-ADBLOCK-START"
    const val LEGACY_END_MARKER = "# <<< VEIL-ADBLOCK-END"
    const val START_MARKER = "# >>> VEIL START"
    const val END_MARKER = "# <<< VEIL END"

    val TRACKER_DOMAINS: List<String> = listOf(
        // Google Ads & Analytics
        "googleadservices.com",
        "www.googleadservices.com",
        "pagead2.googlesyndication.com",
        "tpc.googlesyndication.com",
        "adservice.google.com",
        "doubleclick.net",
        "ad.doubleclick.net",
        "stats.g.doubleclick.net",
        "cm.g.doubleclick.net",
        "google-analytics.com",
        "www.google-analytics.com",
        "ssl.google-analytics.com",
        "analytics.google.com",
        "googletagmanager.com",
        "www.googletagmanager.com",
        // Ad Networks & Trackers
        "scorecardresearch.com",
        "sb.scorecardresearch.com",
        "cdn.taboola.com",
        "trc.taboola.com",
        "widgets.outbrain.com",
        "log.outbrainimg.com",
        "static.criteo.net",
        "gum.criteo.com",
        "ib.adnxs.com",
        "acdn.adnxs.com",
        "pixel.advertising.com",
        "ads.pubmatic.com",
        "pixel.rubiconproject.com",
        "securepubads.g.doubleclick.net",
        "amazon-adsystem.com",
        "aax.amazon-adsystem.com",
        "c.amazon-adsystem.com",
        "bat.bing.com",
        "ads.yahoo.com",
        "analytics.yahoo.com",
        // Session Replay & Product Analytics
        "static.hotjar.com",
        "script.hotjar.com",
        "vars.hotjar.com",
        "api.mixpanel.com",
        "cdn.mxpnl.com",
        "api.segment.io",
        "cdn.segment.com",
        "api.amplitude.com",
        "cdn.amplitude.com",
        "rs.fullstory.com",
        "edge.fullstory.com",
        "clarity.ms",
        "www.clarity.ms",
        // Social, Mobile & Browser Trackers
        "pixel.facebook.com",
        "an.facebook.com",
        "analytics.tiktok.com",
        "ads-api.twitter.com",
        "analytics.twitter.com",
        "px.ads.linkedin.com",
        "snap.licdn.com",
        "ct.pinterest.com",
        "telemetry.mozilla.org",
        "incoming.telemetry.mozilla.org",
        "app-measurement.com",
        "firebaselogging-pa.googleapis.com"
    )

    private val domainSet: Set<String> = TRACKER_DOMAINS.map { it.lowercase() }.toSet()

    fun isBlockedDomain(rawHost: String?, extraBlocked: Set<String> = emptySet()): Boolean {
        if (rawHost.isNullOrBlank()) return false
        val normalized = rawHost.trim().trimEnd('.').lowercase()
        if (normalized.isEmpty()) return false
        if (normalized in domainSet || normalized in extraBlocked) return true

        // Subdomain match: walk parent suffixes so e.g. foo.doubleclick.net matches doubleclick.net.
        var dotIdx = normalized.indexOf('.')
        while (dotIdx > 0 && dotIdx < normalized.length - 1) {
            val parent = normalized.substring(dotIdx + 1)
            if (parent in domainSet || parent in extraBlocked) return true
            dotIdx = normalized.indexOf('.', dotIdx + 1)
        }
        return false
    }

    fun hasVeilMarker(hostsText: String): Boolean =
        hostsText.contains(START_MARKER) || hostsText.contains(LEGACY_START_MARKER)

    fun stripVeilBlocks(hostsText: String): String {
        val newline = if (hostsText.contains("\r\n")) "\r\n" else "\n"
        var cleaned = hostsText
        val markerPairs = listOf(
            LEGACY_START_MARKER to LEGACY_END_MARKER,
            START_MARKER to END_MARKER
        )
        for ((start, end) in markerPairs) {
            val pattern = Regex(
                "(?:\\r?\\n)?${Regex.escape(start)}.*?${Regex.escape(end)}(?:\\r?\\n)?",
                setOf(RegexOption.DOT_MATCHES_ALL)
            )
            cleaned = pattern.replace(cleaned, newline)
            val truncatedIdx = cleaned.indexOf(start)
            if (truncatedIdx >= 0) {
                cleaned = cleaned.substring(0, truncatedIdx)
            }
        }
        val stripped = cleaned.trimEnd('\r', '\n')
        return if (stripped.isEmpty()) "" else stripped + newline
    }

    fun buildVeilHostsBlock(
        domains: List<String> = TRACKER_DOMAINS,
        newline: String = "\n"
    ): String {
        val sb = StringBuilder()
        sb.append(START_MARKER).append(newline)
        for (domain in domains) {
            sb.append("0.0.0.0 ").append(domain).append(newline)
            sb.append(":: ").append(domain).append(newline)
        }
        sb.append(END_MARKER).append(newline)
        return sb.toString()
    }

    fun buildEnabledHostsContent(
        original: String,
        domains: List<String> = TRACKER_DOMAINS
    ): String {
        val newline = if (original.contains("\r\n")) "\r\n" else "\n"
        val base = stripVeilBlocks(original)
        val prefix = if (base.isEmpty()) "" else base + newline
        return prefix + buildVeilHostsBlock(domains, newline)
    }
}
