package dev.veil.android.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.security.SecureRandom
import java.time.Instant
import java.time.ZoneId
import java.util.concurrent.TimeUnit

data class DnsResolverInfo(
    val ip: String,
    val countryCode: String,
    val org: String,
    val asn: Int?
)

data class Ipv6ProbeInfo(
    val ip: String,
    val countryCode: String,
    val org: String = ""
)

/**
 * One-Click Leak Self-Test diagnostics (6 checks):
 * 1. Timezone Parity (effective UTC offset + DST)
 * 2. DNS Resolver Check (bash.ws reflector + public privacy DNS allowlist)
 * 3. IPv6 Egress Check (Cloudflare IPv6 trace)
 * 4. Active STUN / WebRTC UDP Leak Probe (RFC 5389 Binding Request)
 * 5. Android Privacy Hygiene Audit (Wi-Fi/BLE background scanning, Private DNS, Always-On Lockdown)
 * 6. Local Layer Integrity (VPN/Private DNS/Trackers/Location/Privilege state)
 */
object LeakDiagnostics {
    const val MAX_DNS_PROBE_BYTES = 65_536
    private const val STUN_MAGIC_COOKIE = 0x2112A442

    val KNOWN_PUBLIC_DNS_ASNS: Map<Int, String> = mapOf(
        13335 to "Cloudflare",
        15169 to "Google",
        19281 to "Quad9",
        34939 to "NextDNS",
        36692 to "OpenDNS",
        20940 to "Akamai"
    )

    private val PUBLIC_DNS_ORG_KEYWORDS = listOf(
        "cloudflare",
        "google",
        "quad9",
        "nextdns",
        "adguard",
        "opendns",
        "cisco"
    )

    private val ORG_STOP_WORDS = setOf(
        "inc", "llc", "ltd", "corp", "gmbh", "b.v.", "bv", "network", "networks", "as", "the"
    )

    private val validZones: Set<String> by lazy { ZoneId.getAvailableZoneIds() }

    fun effectiveUtcOffsetMinutes(ianaTz: String?): Int? {
        if (ianaTz.isNullOrBlank() || ianaTz !in validZones) return null
        return runCatching {
            ZoneId.of(ianaTz).rules.getOffset(Instant.now()).totalSeconds / 60
        }.getOrNull()
    }

    fun checkTimezoneParity(exitInfo: ExitInfo?, activeOsTz: String): DiagnosticCheck {
        if (exitInfo == null || exitInfo.ianaTz.isBlank()) {
            return DiagnosticCheck(
                key = "timezone",
                title = "Timezone Parity",
                status = DiagnosticStatus.WARN,
                summary = "Exit IP not yet detected",
                detail = "Refresh exit IP first to verify timezone parity.",
                fixAction = "refresh_ip"
            )
        }

        if (activeOsTz.isNotBlank() && activeOsTz == exitInfo.ianaTz) {
            return DiagnosticCheck(
                key = "timezone",
                title = "Timezone Parity",
                status = DiagnosticStatus.PASS,
                summary = "Matched ($activeOsTz)",
                detail = "Android timezone matches VPN exit ${exitInfo.ianaTz}."
            )
        }

        val exitOff = effectiveUtcOffsetMinutes(exitInfo.ianaTz)
        val activeOff = effectiveUtcOffsetMinutes(activeOsTz)
        if (exitOff != null && activeOff != null && exitOff == activeOff) {
            return DiagnosticCheck(
                key = "timezone",
                title = "Timezone Parity",
                status = DiagnosticStatus.PASS,
                summary = "Equivalent UTC offset (${exitInfo.utcOffset})",
                detail = "Android TZ '$activeOsTz' matches the effective UTC offset of ${exitInfo.ianaTz}."
            )
        }

        return DiagnosticCheck(
            key = "timezone",
            title = "Timezone Parity",
            status = DiagnosticStatus.FAIL,
            summary = "Mismatch: OS is '$activeOsTz', VPN is '${exitInfo.ianaTz}'",
            detail = "Detected exit ${exitInfo.ianaTz} (${exitInfo.utcOffset}) does not match Android TZ '$activeOsTz'.",
            fixAction = "sync_timezone"
        )
    }

    fun isPublicPrivacyDns(asn: Int?, org: String): Boolean {
        if (asn != null && asn in KNOWN_PUBLIC_DNS_ASNS) return true
        val lower = org.lowercase()
        return PUBLIC_DNS_ORG_KEYWORDS.any { it in lower }
    }

    fun orgTokensOverlap(a: String, b: String): Boolean {
        val toksA = a.lowercase().replace(",", " ").split(Regex("\\s+"))
            .filter { it.length >= 3 && it !in ORG_STOP_WORDS }.toSet()
        val toksB = b.lowercase().replace(",", " ").split(Regex("\\s+"))
            .filter { it.length >= 3 && it !in ORG_STOP_WORDS }.toSet()
        return toksA.intersect(toksB).isNotEmpty()
    }

    fun defaultDnsProbe(
        client: OkHttpClient = defaultClient(12_000L),
        resolveHost: (String) -> Unit = { host -> runCatching { InetAddress.getAllByName(host) } }
    ): List<DnsResolverInfo> {
        val bytes = ByteArray(8)
        SecureRandom().nextBytes(bytes)
        val testId = bytes.joinToString("") { "%02x".format(it) }

        for (idx in 1..4) {
            resolveHost("$idx.$testId.bash.ws")
        }

        val req = Request.Builder()
            .url("https://bash.ws/dnsleak/test/$testId?json")
            .header("User-Agent", "Veil-Android/${UpdateChecker.APP_VERSION}")
            .header("Accept", "application/json")
            .build()

        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) throw IllegalStateException("DNS reflector HTTP ${resp.code}")
            val raw = resp.body?.bytes() ?: ByteArray(0)
            if (raw.size > MAX_DNS_PROBE_BYTES) {
                throw IllegalStateException("DNS reflector response exceeds $MAX_DNS_PROBE_BYTES bytes")
            }
            val arr = Json.parseToJsonElement(raw.toString(Charsets.UTF_8)).jsonArray
            val out = mutableListOf<DnsResolverInfo>()
            for (el in arr) {
                val item = runCatching { el.jsonObject }.getOrNull() ?: continue
                if (item["type"]?.jsonPrimitive?.content != "dns") continue
                val ip = item["ip"]?.jsonPrimitive?.content?.trim().orEmpty()
                if (ip.isEmpty()) continue
                val cc = (item["country"] ?: item["country_code"])?.jsonPrimitive?.content?.trim()?.uppercase().orEmpty()
                val org = (item["asn"] ?: item["org"])?.jsonPrimitive?.content?.trim().orEmpty()
                val asnNum = item["asn"]?.jsonPrimitive?.intOrNull ?: run {
                    if (org.uppercase().startsWith("AS")) {
                        org.split(" ").firstOrNull()?.drop(2)?.toIntOrNull()
                    } else null
                }
                out.add(DnsResolverInfo(ip = ip, countryCode = cc, org = org, asn = asnNum))
            }
            return out
        }
    }

    fun checkDnsResolvers(
        exitInfo: ExitInfo?,
        proxyMode: Boolean = false,
        privateDnsMode: String = "unknown",
        probeFn: () -> List<DnsResolverInfo> = { defaultDnsProbe() }
    ): DiagnosticCheck {
        if (proxyMode) {
            return DiagnosticCheck(
                key = "dns",
                title = "DNS Resolver Check",
                status = DiagnosticStatus.INFO,
                summary = "Proxy mode: OS DNS is un-tunneled",
                detail = "Lookup proxy mode does not tunnel raw Android OS DNS queries. Configure Private DNS (DoT) or a full VPN."
            )
        }

        val resolvers = try {
            probeFn()
        } catch (exc: Exception) {
            return DiagnosticCheck(
                key = "dns",
                title = "DNS Resolver Check",
                status = DiagnosticStatus.WARN,
                summary = "Inconclusive — DNS probe unreachable",
                detail = "DNS reflector request failed cleanly (no false leak alarm): ${exc.message}"
            )
        }

        if (resolvers.isEmpty()) {
            return DiagnosticCheck(
                key = "dns",
                title = "DNS Resolver Check",
                status = DiagnosticStatus.WARN,
                summary = "Inconclusive — no resolvers returned",
                detail = "DNS reflector returned an empty resolver list."
            )
        }

        val exitCc = exitInfo?.countryCode?.uppercase().orEmpty()
        val exitIsp = exitInfo?.isp.orEmpty()
        val countries = resolvers.mapNotNull { it.countryCode.takeIf(String::isNotBlank) }.toSet()
        val nonPublicForeign = mutableListOf<String>()
        var sawPublic = false
        var sawVpnMatch = false

        for (r in resolvers) {
            if (exitIsp.isNotBlank() && orgTokensOverlap(exitIsp, r.org)) {
                sawVpnMatch = true
                continue
            }
            if (isPublicPrivacyDns(r.asn, r.org)) {
                sawPublic = true
                continue
            }
            if (exitCc.isNotBlank() && r.countryCode.isNotBlank() && r.countryCode != exitCc) {
                nonPublicForeign.add("${r.ip} (${r.org.ifBlank { "Unknown" }}, ${r.countryCode})")
            }
        }

        if (nonPublicForeign.isNotEmpty() && countries.size > 1) {
            return DiagnosticCheck(
                key = "dns",
                title = "DNS Resolver Check",
                status = DiagnosticStatus.FAIL,
                summary = "Split DNS leak detected",
                detail = "Mixed resolvers across countries: ${nonPublicForeign.joinToString(", ")}",
                fixAction = "configure_private_dns"
            )
        }
        if (nonPublicForeign.isNotEmpty()) {
            return DiagnosticCheck(
                key = "dns",
                title = "DNS Resolver Check",
                status = DiagnosticStatus.FAIL,
                summary = "Possible ISP DNS leak detected",
                detail = "Foreign residential/ISP resolver(s): ${nonPublicForeign.joinToString(", ")}",
                fixAction = "configure_private_dns"
            )
        }
        if (sawVpnMatch) {
            return DiagnosticCheck(
                key = "dns",
                title = "DNS Resolver Check",
                status = DiagnosticStatus.PASS,
                summary = "VPN DNS active",
                detail = "Verified ${resolvers.size} resolver(s) matching VPN ASN/organization."
            )
        }
        if (sawPublic) {
            val pdnsNote = if (privateDnsMode == "hostname") " (Android Private DNS active)" else ""
            return DiagnosticCheck(
                key = "dns",
                title = "DNS Resolver Check",
                status = DiagnosticStatus.PASS,
                summary = "Public / Privacy DNS resolver detected",
                detail = "Queries resolved via known public/anycast DNS$pdnsNote."
            )
        }
        return DiagnosticCheck(
            key = "dns",
            title = "DNS Resolver Check",
            status = DiagnosticStatus.PASS,
            summary = "DNS resolvers match exit region",
            detail = "Observed ${resolvers.size} resolver(s) within ${exitCc.ifBlank { "current" }} region."
        )
    }

    fun defaultIpv6Probe(client: OkHttpClient = defaultClient(3_000L)): Ipv6ProbeInfo? {
        return runCatching {
            val req = Request.Builder()
                .url("https://[2606:4700:4700::1111]/cdn-cgi/trace")
                .header("User-Agent", "Veil-Android/${UpdateChecker.APP_VERSION}")
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val body = resp.body?.string().orEmpty()
                var ipVal = ""
                var locVal = ""
                for (line in body.lineSequence()) {
                    when {
                        line.startsWith("ip=") -> ipVal = line.substringAfter("ip=").trim()
                        line.startsWith("loc=") -> locVal = line.substringAfter("loc=").trim().uppercase()
                    }
                }
                if (ipVal.isNotEmpty()) Ipv6ProbeInfo(ip = ipVal, countryCode = locVal) else null
            }
        }.getOrNull()
    }

    fun checkIpv6Egress(
        exitInfo: ExitInfo?,
        proxyMode: Boolean = false,
        probeFn: () -> Ipv6ProbeInfo? = { defaultIpv6Probe() }
    ): DiagnosticCheck {
        val v6 = runCatching { probeFn() }.getOrNull()
        if (v6 == null || v6.ip.isBlank()) {
            return DiagnosticCheck(
                key = "ipv6",
                title = "IPv6 Egress",
                status = DiagnosticStatus.PASS,
                summary = "IPv6 blocked / unavailable",
                detail = "Direct IPv6 probe did not reach the internet (no IPv6 leak)."
            )
        }

        val exitOrg = exitInfo?.isp.orEmpty()
        val exitCc = exitInfo?.countryCode?.uppercase().orEmpty()

        if (exitOrg.isNotBlank() && v6.org.isNotBlank() && orgTokensOverlap(exitOrg, v6.org)) {
            if (exitCc.isNotBlank() && v6.countryCode.isNotBlank() && v6.countryCode != exitCc) {
                return DiagnosticCheck(
                    key = "ipv6",
                    title = "IPv6 Egress",
                    status = DiagnosticStatus.WARN,
                    summary = "Tunneled IPv6 with GeoIP variance (${v6.countryCode} vs $exitCc)",
                    detail = "IPv6 ${v6.ip} belongs to same VPN org (${v6.org}) but geolocates to ${v6.countryCode}."
                )
            }
            return DiagnosticCheck(
                key = "ipv6",
                title = "IPv6 Egress",
                status = DiagnosticStatus.PASS,
                summary = "Tunneled IPv6 (${v6.ip})",
                detail = "IPv6 egress matches VPN organization (${v6.org})."
            )
        }

        if (exitCc.isNotBlank() && v6.countryCode.isNotBlank() && v6.countryCode == exitCc && v6.org.isBlank()) {
            return DiagnosticCheck(
                key = "ipv6",
                title = "IPv6 Egress",
                status = DiagnosticStatus.PASS,
                summary = "IPv6 exit in same region (${v6.countryCode})",
                detail = "IPv6 address ${v6.ip} exited in ${v6.countryCode}."
            )
        }

        val prefix = if (proxyMode) "Direct OS IPv6 egress reachable (proxy mode)" else "IPv6 leak detected"
        return DiagnosticCheck(
            key = "ipv6",
            title = "IPv6 Egress",
            status = DiagnosticStatus.FAIL,
            summary = "$prefix: ${v6.ip} (${v6.countryCode.ifBlank { "Unknown" }})",
            detail = "IPv6 egress ${v6.ip} (${v6.org.ifBlank { "unknown org" }}, ${v6.countryCode}) differs from IPv4 exit (${exitOrg.ifBlank { "unknown" }}, $exitCc).",
            fixAction = "enable_ipv6_guard"
        )
    }

    /**
     * Builds an RFC 5389 STUN Binding Request (20 bytes) using the given 12-byte transaction ID.
     */
    fun buildStunBindingRequest(txId: ByteArray): ByteArray {
        require(txId.size == 12) { "STUN transaction ID must be 12 bytes" }
        val req = ByteArray(20)
        // Message Type: 0x0001 (Binding Request), Length: 0x0000
        req[0] = 0x00
        req[1] = 0x01
        req[2] = 0x00
        req[3] = 0x00
        // Magic Cookie: 0x2112A442
        req[4] = ((STUN_MAGIC_COOKIE ushr 24) and 0xFF).toByte()
        req[5] = ((STUN_MAGIC_COOKIE ushr 16) and 0xFF).toByte()
        req[6] = ((STUN_MAGIC_COOKIE ushr 8) and 0xFF).toByte()
        req[7] = (STUN_MAGIC_COOKIE and 0xFF).toByte()
        System.arraycopy(txId, 0, req, 8, 12)
        return req
    }

    /**
     * Parses RFC 5389 XOR-MAPPED-ADDRESS (0x0020) or MAPPED-ADDRESS (0x0001) from a STUN Binding Response.
     */
    fun parseStunMappedAddress(response: ByteArray, expectedTxId: ByteArray): String? {
        if (response.size < 20 || expectedTxId.size != 12) return null
        val msgType = ((response[0].toInt() and 0xFF) shl 8) or (response[1].toInt() and 0xFF)
        if (msgType != 0x0101) return null // Binding Success Response
        val msgLen = ((response[2].toInt() and 0xFF) shl 8) or (response[3].toInt() and 0xFF)
        val magic = ((response[4].toInt() and 0xFF) shl 24) or
            ((response[5].toInt() and 0xFF) shl 16) or
            ((response[6].toInt() and 0xFF) shl 8) or
            (response[7].toInt() and 0xFF)
        if (magic != STUN_MAGIC_COOKIE) return null
        for (i in 0 until 12) {
            if (response[8 + i] != expectedTxId[i]) return null
        }

        val end = (20 + msgLen).coerceAtMost(response.size)
        var offset = 20
        var fallbackMapped: String? = null
        while (offset + 4 <= end) {
            val attrType = ((response[offset].toInt() and 0xFF) shl 8) or (response[offset + 1].toInt() and 0xFF)
            val attrLen = ((response[offset + 2].toInt() and 0xFF) shl 8) or (response[offset + 3].toInt() and 0xFF)
            val valOffset = offset + 4
            if (valOffset + attrLen > end) break

            if ((attrType == 0x0020 || attrType == 0x0001) && attrLen >= 8) {
                val family = response[valOffset + 1].toInt() and 0xFF
                val isXor = attrType == 0x0020
                if (family == 0x01 && attrLen >= 8) {
                    val addr = ByteArray(4)
                    for (i in 0 until 4) {
                        val b = response[valOffset + 4 + i].toInt() and 0xFF
                        addr[i] = (if (isXor) b xor (response[4 + i].toInt() and 0xFF) else b).toByte()
                    }
                    val ip = InetAddress.getByAddress(addr).hostAddress
                    if (isXor) return ip else fallbackMapped = ip
                } else if (family == 0x02 && attrLen >= 20) {
                    val addr = ByteArray(16)
                    for (i in 0 until 16) {
                        val b = response[valOffset + 4 + i].toInt() and 0xFF
                        val mask = if (i < 4) response[4 + i].toInt() and 0xFF else expectedTxId[i - 4].toInt() and 0xFF
                        addr[i] = (if (isXor) b xor mask else b).toByte()
                    }
                    val ip = InetAddress.getByAddress(addr).hostAddress
                    if (isXor) return ip else fallbackMapped = ip
                }
            }
            val paddedLen = (attrLen + 3) and 0xFFFC
            offset = valOffset + paddedLen
        }
        return fallbackMapped
    }

    fun defaultStunProbe(): String? {
        val servers = listOf("stun.cloudflare.com" to 3478, "stun.l.google.com" to 19302)
        val rng = SecureRandom()
        for ((host, port) in servers) {
            val result = runCatching {
                val txId = ByteArray(12).also { rng.nextBytes(it) }
                val payload = buildStunBindingRequest(txId)
                DatagramSocket().use { sock ->
                    sock.soTimeout = 2_500
                    val addr = InetAddress.getByName(host)
                    sock.send(DatagramPacket(payload, payload.size, addr, port))
                    val buf = ByteArray(512)
                    val resp = DatagramPacket(buf, buf.size)
                    sock.receive(resp)
                    parseStunMappedAddress(buf.copyOf(resp.length), txId)
                }
            }.getOrNull()
            if (!result.isNullOrBlank()) return result
        }
        return null
    }

    fun checkStunWebRtcLeak(
        exitInfo: ExitInfo?,
        proxyMode: Boolean = false,
        probeFn: () -> String? = { defaultStunProbe() }
    ): DiagnosticCheck {
        val stunIp = runCatching { probeFn() }.getOrNull()
        if (stunIp.isNullOrBlank()) {
            return DiagnosticCheck(
                key = "webrtc_stun",
                title = "WebRTC / STUN UDP Probe",
                status = DiagnosticStatus.PASS,
                summary = "STUN UDP blocked / unreachable",
                detail = "UDP STUN binding requests did not expose a reflexive IP address."
            )
        }
        val exitIp = exitInfo?.ip.orEmpty()
        if (exitIp.isNotBlank() && stunIp == exitIp) {
            return DiagnosticCheck(
                key = "webrtc_stun",
                title = "WebRTC / STUN UDP Probe",
                status = DiagnosticStatus.PASS,
                summary = "STUN reflects VPN exit ($stunIp)",
                detail = "Reflexive STUN UDP address matches your active exit IP ($exitIp)."
            )
        }
        if (exitIp.isBlank()) {
            return DiagnosticCheck(
                key = "webrtc_stun",
                title = "WebRTC / STUN UDP Probe",
                status = DiagnosticStatus.INFO,
                summary = "STUN returned $stunIp (no exit IP baseline)",
                detail = "Refresh exit IP first to verify whether STUN UDP bypasses your VPN."
            )
        }
        val prefix = if (proxyMode) "Direct UDP STUN reachable (proxy mode)" else "WebRTC / STUN UDP leak detected"
        return DiagnosticCheck(
            key = "webrtc_stun",
            title = "WebRTC / STUN UDP Probe",
            status = DiagnosticStatus.FAIL,
            summary = "$prefix: $stunIp vs exit $exitIp",
            detail = "UDP STUN exposed $stunIp while HTTPS exit IP is $exitIp. Block WebRTC UDP or use Veil Shielded Browser.",
            fixAction = "enable_webrtc_block"
        )
    }

    fun checkAndroidHygiene(
        hygiene: PrivacyHygieneSnapshot?,
        thirdPartyVpnActive: Boolean
    ): DiagnosticCheck {
        if (hygiene == null) {
            return DiagnosticCheck(
                key = "android_hygiene",
                title = "Android Privacy Hygiene",
                status = DiagnosticStatus.INFO,
                summary = "Hygiene state not yet sampled",
                detail = "Refresh system state to inspect Wi-Fi/BLE scanning, Private DNS, and Always-On VPN lockdown."
            )
        }

        val warnings = mutableListOf<String>()
        val notes = mutableListOf<String>()
        var fix: String? = null

        if (hygiene.wifiScanAlwaysEnabled == true || hygiene.bleScanAlwaysEnabled == true) {
            val parts = listOfNotNull(
                if (hygiene.wifiScanAlwaysEnabled == true) "Wi-Fi" else null,
                if (hygiene.bleScanAlwaysEnabled == true) "BLE" else null
            )
            warnings.add("Background ${parts.joinToString("/")} scanning is ON (location leak risk)")
            fix = "block_bg_scanning"
        } else if (hygiene.wifiScanAlwaysEnabled == false && hygiene.bleScanAlwaysEnabled == false) {
            notes.add("Background Wi-Fi/BLE scanning OFF")
        }

        when (hygiene.privateDnsMode) {
            "hostname" -> notes.add("Strict Private DNS (${hygiene.privateDnsSpecifier})")
            "off" -> {
                warnings.add("Android Private DNS is OFF")
                if (fix == null) fix = "configure_private_dns"
            }
            else -> notes.add("Private DNS: ${hygiene.privateDnsMode}")
        }

        if (thirdPartyVpnActive) {
            when (hygiene.alwaysOnVpnLockdown) {
                true -> notes.add("Always-On VPN Lockdown ON (${hygiene.alwaysOnVpnApp ?: "VPN"})")
                false -> notes.add("Always-On VPN Lockdown OFF (enable in VPN Settings for non-root kill switch)")
                null -> notes.add("Always-On VPN Lockdown unreadable without Shizuku/Root")
            }
        }

        if (hygiene.adbEnabled == true) {
            notes.add("USB Debugging (ADB) is enabled")
        }

        if (warnings.isNotEmpty()) {
            return DiagnosticCheck(
                key = "android_hygiene",
                title = "Android Privacy Hygiene",
                status = DiagnosticStatus.WARN,
                summary = warnings.first(),
                detail = (warnings + notes).joinToString(" | "),
                fixAction = fix
            )
        }

        return DiagnosticCheck(
            key = "android_hygiene",
            title = "Android Privacy Hygiene",
            status = DiagnosticStatus.PASS,
            summary = "Android system hygiene verified",
            detail = notes.ifEmpty { listOf("No Android privacy hygiene warnings found.") }.joinToString(" | ")
        )
    }

    fun checkLocalIntegrity(
        status: EnforcementStatus,
        resolveHostFn: (String) -> List<String> = { host ->
            runCatching { InetAddress.getAllByName(host).mapNotNull { it.hostAddress }.sorted() }
                .getOrDefault(emptyList())
        }
    ): DiagnosticCheck {
        val issues = mutableListOf<String>()
        val notes = mutableListOf<String>()

        notes.add("Privilege: ${status.privilegeTier.label}")
        if (status.thirdPartyVpnActive) {
            notes.add("Active VPN transport (${status.activeVpnInterface ?: "tun"})")
        } else if (status.localDnsVpnActive) {
            val mode = if (status.localDnsDohEnabled) "DoH" else "UDP"
            notes.add("Veil Local DNS Shield ON ($mode, ${status.localDnsBlockedCount} blocked)")
        } else {
            notes.add("No VPN transport detected")
        }

        if (status.hostsBlockerActive || status.localDnsVpnActive) {
            val resolved = resolveHostFn("doubleclick.net")
            when {
                resolved.any { it == "0.0.0.0" || it == "::" || it == "0:0:0:0:0:0:0:0" } ->
                    notes.add("Tracker sinkhole verified (doubleclick.net -> 0.0.0.0/::)")
                resolved.isEmpty() ->
                    notes.add("Tracker sinkhole verified (doubleclick.net blocked)")
                else ->
                    issues.add("Tracker sinkhole enabled but doubleclick.net resolved to $resolved")
            }
        }

        if (status.privateDnsMode == "hostname" && status.privateDnsSpecifier.isNotBlank()) {
            notes.add("Private DNS: ${status.privateDnsSpecifier}")
        } else {
            notes.add("Private DNS: ${status.privateDnsMode}")
        }

        if (status.killSwitchActive) notes.add("Root Kill Switch: ON")
        if (status.ipv6GuardActive) notes.add("Root IPv6 Guard: ON")
        if (status.webrtcUdpBlocked) notes.add("Root WebRTC UDP Block: ON")
        if (status.locationEnabled == false) notes.add("OS Location: OFF")

        if (issues.isNotEmpty()) {
            return DiagnosticCheck(
                key = "integrity",
                title = "Local Layer Integrity",
                status = DiagnosticStatus.FAIL,
                summary = "Tracker sinkhole or layer drift detected",
                detail = issues.joinToString("; "),
                fixAction = "reapply_layers"
            )
        }

        return DiagnosticCheck(
            key = "integrity",
            title = "Local Layer Integrity",
            status = DiagnosticStatus.PASS,
            summary = "Active Android layers verified",
            detail = notes.joinToString(" | ")
        )
    }

    fun runLeakSelfTest(
        exitInfo: ExitInfo?,
        status: EnforcementStatus,
        proxyMode: Boolean = false,
        dnsProbeFn: () -> List<DnsResolverInfo> = { defaultDnsProbe() },
        ipv6ProbeFn: () -> Ipv6ProbeInfo? = { defaultIpv6Probe() },
        stunProbeFn: () -> String? = { defaultStunProbe() },
        resolveHostFn: (String) -> List<String> = { host ->
            runCatching { InetAddress.getAllByName(host).mapNotNull { it.hostAddress }.sorted() }
                .getOrDefault(emptyList())
        }
    ): DiagnosticsReport {
        val checks = listOf(
            checkTimezoneParity(exitInfo, status.activeOsTz),
            checkDnsResolvers(exitInfo, proxyMode, status.privateDnsMode, dnsProbeFn),
            checkIpv6Egress(exitInfo, proxyMode, ipv6ProbeFn),
            checkStunWebRtcLeak(exitInfo, proxyMode, stunProbeFn),
            checkAndroidHygiene(status.hygiene, status.thirdPartyVpnActive),
            checkLocalIntegrity(status, resolveHostFn)
        )
        val statuses = checks.map { it.status }.toSet()
        val overall = when {
            DiagnosticStatus.FAIL in statuses -> DiagnosticStatus.FAIL
            DiagnosticStatus.WARN in statuses -> DiagnosticStatus.WARN
            else -> DiagnosticStatus.PASS
        }
        return DiagnosticsReport(
            ranAtUtc = Instant.now().toString(),
            overall = overall,
            checks = checks
        )
    }

    private fun defaultClient(timeoutMs: Long): OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()
}
