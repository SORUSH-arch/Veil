package dev.veil.android.platform

import android.content.Context
import android.provider.Settings
import dev.veil.android.core.PrivacyHygieneSnapshot
import dev.veil.android.core.PrivilegeTier
import dev.veil.android.core.TrackerBlocklist
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.TimeZone

/**
 * High-level Android enforcement coordinator wrapping Standard read-only checks,
 * Shizuku shell commands (TZ, Location, Private DNS, Wi-Fi/BLE Scan Guard, Always-On Lockdown),
 * and Root (su) hosts + VPN-UID-safe iptables enforcement + DNS cache flush.
 */
class AndroidEnforcer(
    private val context: Context,
    private val privilegeController: PrivilegeController,
    private val snapshotStore: StateSnapshotStore,
    private val dotReachabilityProbe: (String) -> Boolean = Companion::probeDotPort853
) {
    fun getActiveOsTimezone(): String = TimeZone.getDefault().id

    fun isAutoTimeZoneEnabled(): Boolean? = runCatching {
        Settings.Global.getInt(context.contentResolver, Settings.Global.AUTO_TIME_ZONE) == 1
    }.getOrNull()

    fun isLocationEnabled(): Boolean? = runCatching {
        @Suppress("DEPRECATION")
        val mode = Settings.Secure.getInt(context.contentResolver, Settings.Secure.LOCATION_MODE)
        mode != Settings.Secure.LOCATION_MODE_OFF
    }.getOrNull()

    suspend fun readPrivacyHygiene(tier: PrivilegeTier): PrivacyHygieneSnapshot {
        var wifiScan = readGlobalInt("wifi_scan_always_enabled")?.let { it == 1 }
        var bleScan = readGlobalInt("ble_scan_always_enabled")?.let { it == 1 }
        var pdnsMode = normalizePrivateDnsMode(readGlobalString("private_dns_mode"))
        var pdnsSpec = readGlobalString("private_dns_specifier").orEmpty()
        var alwaysOnApp = readSecureString("always_on_vpn_app")?.takeIf { it.isNotBlank() && it != "null" }
        var alwaysOnLockdown = readSecureInt("always_on_vpn_lockdown")?.let { it == 1 }
        var adbEnabled = readGlobalInt(Settings.Global.ADB_ENABLED)?.let { it == 1 }
        var captivePortal = readGlobalInt("captive_portal_mode")

        if (tier != PrivilegeTier.STANDARD && (alwaysOnApp == null || alwaysOnLockdown == null || wifiScan == null)) {
            val res = privilegeController.execPrivileged(PrivilegedCommandBuilder.buildAuditSettingsCommand(), tier)
            if (res.isSuccess) {
                val kv = parseKeyValueLines(res.stdout)
                wifiScan = wifiScan ?: kv["wifi_scan_always_enabled"]?.toIntOrNull()?.let { it == 1 }
                bleScan = bleScan ?: kv["ble_scan_always_enabled"]?.toIntOrNull()?.let { it == 1 }
                if (pdnsMode == "unknown" && kv["private_dns_mode"] != null) {
                    pdnsMode = normalizePrivateDnsMode(kv["private_dns_mode"])
                }
                if (pdnsSpec.isBlank() && !kv["private_dns_specifier"].isNullOrBlank() && kv["private_dns_specifier"] != "null") {
                    pdnsSpec = kv["private_dns_specifier"]!!
                }
                alwaysOnApp = alwaysOnApp ?: kv["always_on_vpn_app"]?.takeIf { it.isNotBlank() && it != "null" }
                alwaysOnLockdown = alwaysOnLockdown ?: kv["always_on_vpn_lockdown"]?.toIntOrNull()?.let { it == 1 }
                adbEnabled = adbEnabled ?: kv["adb_enabled"]?.toIntOrNull()?.let { it == 1 }
                captivePortal = captivePortal ?: kv["captive_portal_mode"]?.toIntOrNull()
            }
        }

        return PrivacyHygieneSnapshot(
            wifiScanAlwaysEnabled = wifiScan,
            bleScanAlwaysEnabled = bleScan,
            privateDnsMode = pdnsMode,
            privateDnsSpecifier = pdnsSpec,
            alwaysOnVpnApp = alwaysOnApp,
            alwaysOnVpnLockdown = alwaysOnLockdown,
            adbEnabled = adbEnabled,
            captivePortalMode = captivePortal
        )
    }

    suspend fun detectActiveVpnUid(tier: PrivilegeTier, overrideUid: Int? = null): Pair<String?, Int?> {
        if (overrideUid != null && overrideUid >= 0) {
            return "override" to overrideUid
        }
        if (tier == PrivilegeTier.STANDARD) return null to null
        val res = privilegeController.execPrivileged(
            PrivilegedCommandBuilder.buildDetectActiveVpnAppCommand(),
            tier
        )
        if (!res.isSuccess) return null to null
        val line = res.stdout.lineSequence().firstOrNull { it.contains(':') }?.trim() ?: return null to null
        val pkg = line.substringBefore(':').trim().takeIf { it.isNotBlank() && it != "null" }
        val uid = line.substringAfter(':').trim().toIntOrNull()
        return pkg to uid
    }

    suspend fun syncTimezone(ianaTz: String, tier: PrivilegeTier): Result<String> {
        if (tier == PrivilegeTier.STANDARD) {
            return Result.failure(
                IllegalStateException("Auto timezone sync requires Shizuku or Root; open Date & Time settings to set '$ianaTz' manually.")
            )
        }
        snapshotStore.update { snap ->
            snap.copy(
                originalTimezone = snap.originalTimezone ?: getActiveOsTimezone(),
                originalAutoTimeZone = snap.originalAutoTimeZone ?: isAutoTimeZoneEnabled()
            )
        }
        val cmd = PrivilegedCommandBuilder.buildSyncTimezoneCommand(ianaTz)
        val res = privilegeController.execPrivileged(cmd, tier)
        return if (res.isSuccess) {
            Result.success("Android timezone synced to $ianaTz")
        } else {
            Result.failure(IllegalStateException(res.stderr.ifBlank { "Timezone sync failed (exit ${res.exitCode})" }))
        }
    }

    suspend fun restoreTimezone(tier: PrivilegeTier): Result<String> {
        if (tier == PrivilegeTier.STANDARD) {
            return Result.failure(IllegalStateException("Requires Shizuku or Root."))
        }
        val snap = snapshotStore.load()
        val cmd = PrivilegedCommandBuilder.buildRestoreTimezoneCommand(
            originalAutoTz = snap.originalAutoTimeZone ?: true,
            originalTz = snap.originalTimezone
        )
        val res = privilegeController.execPrivileged(cmd, tier)
        return if (res.isSuccess) {
            snapshotStore.update { it.copy(originalTimezone = null, originalAutoTimeZone = null) }
            Result.success("Restored original Android timezone settings")
        } else {
            Result.failure(IllegalStateException(res.stderr.ifBlank { "Restore timezone failed" }))
        }
    }

    suspend fun setLocationGuard(block: Boolean, tier: PrivilegeTier): Result<String> {
        if (tier == PrivilegeTier.STANDARD) {
            return Result.failure(
                IllegalStateException("OS Location toggle requires Shizuku or Root; use Location Settings shortcut.")
            )
        }
        if (block) {
            val currentMode = runCatching {
                @Suppress("DEPRECATION")
                Settings.Secure.getInt(context.contentResolver, Settings.Secure.LOCATION_MODE)
            }.getOrNull()
            snapshotStore.update { snap ->
                snap.copy(originalLocationMode = snap.originalLocationMode ?: currentMode)
            }
        }
        val cmd = PrivilegedCommandBuilder.buildSetLocationCommand(block)
        val res = privilegeController.execPrivileged(cmd, tier)
        return if (res.isSuccess) {
            Result.success(if (block) "Android Location Services disabled" else "Android Location Services enabled")
        } else {
            Result.failure(IllegalStateException(res.stderr.ifBlank { "Location toggle failed" }))
        }
    }

    suspend fun setPrivateDns(mode: String, hostname: String?, tier: PrivilegeTier): Result<String> {
        if (tier == PrivilegeTier.STANDARD) {
            return Result.failure(
                IllegalStateException("Programmatic Private DNS requires Shizuku or Root; open Network Settings to set DoT manually.")
            )
        }
        val cleanHost = hostname?.trim()
        if (mode == "hostname" && !cleanHost.isNullOrEmpty()) {
            val reachable = withContext(Dispatchers.IO) { dotReachabilityProbe(cleanHost) }
            if (!reachable) {
                return Result.failure(
                    IllegalStateException(
                        "Private DNS (DoT port 853) to $cleanHost is blocked on this network. " +
                            "Keeping Private DNS on Automatic so Wi-Fi/mobile data stay online. " +
                            "Use Veil Built-in VPN or Local DNS Shield (DoH port 443) instead."
                    )
                )
            }
        }
        snapshotStore.update { snap ->
            snap.copy(
                originalPrivateDnsMode = snap.originalPrivateDnsMode ?: readGlobalString("private_dns_mode") ?: "opportunistic",
                originalPrivateDnsSpecifier = snap.originalPrivateDnsSpecifier ?: readGlobalString("private_dns_specifier")
            )
        }
        val cmd = runCatching {
            PrivilegedCommandBuilder.buildSetPrivateDnsCommand(mode, cleanHost)
        }.getOrElse { return Result.failure(it) }
        val res = privilegeController.execPrivileged(cmd, tier)
        return if (res.isSuccess) {
            val label = if (mode == "hostname") "Private DNS (DoT) set to $cleanHost" else "Private DNS set to $mode"
            Result.success(label)
        } else {
            Result.failure(IllegalStateException(res.stderr.ifBlank { "Failed to update Private DNS" }))
        }
    }

    suspend fun setBackgroundScanningGuard(block: Boolean, tier: PrivilegeTier): Result<String> {
        if (tier == PrivilegeTier.STANDARD) {
            return Result.failure(
                IllegalStateException("Wi-Fi/BLE background scanning toggle requires Shizuku or Root.")
            )
        }
        if (block) {
            snapshotStore.update { snap ->
                snap.copy(
                    originalWifiScanAlways = snap.originalWifiScanAlways ?: (readGlobalInt("wifi_scan_always_enabled") == 1),
                    originalBleScanAlways = snap.originalBleScanAlways ?: (readGlobalInt("ble_scan_always_enabled") == 1)
                )
            }
        }
        val cmd = PrivilegedCommandBuilder.buildSetBackgroundScanningGuardCommand(block)
        val res = privilegeController.execPrivileged(cmd, tier)
        return if (res.isSuccess) {
            Result.success(
                if (block) "Background Wi-Fi & BLE scanning disabled" else "Background Wi-Fi & BLE scanning restored"
            )
        } else {
            Result.failure(IllegalStateException(res.stderr.ifBlank { "Failed to update Wi-Fi/BLE scan guard" }))
        }
    }

    suspend fun setAlwaysOnVpnLockdown(enabled: Boolean, tier: PrivilegeTier): Result<String> {
        if (tier == PrivilegeTier.STANDARD) {
            return Result.failure(IllegalStateException("Always-On VPN lockdown toggle requires Shizuku or Root."))
        }
        snapshotStore.update { snap ->
            snap.copy(originalAlwaysOnLockdown = snap.originalAlwaysOnLockdown ?: (readSecureInt("always_on_vpn_lockdown") == 1))
        }
        val cmd = PrivilegedCommandBuilder.buildSetAlwaysOnVpnLockdownCommand(enabled)
        val res = privilegeController.execPrivileged(cmd, tier)
        return if (res.isSuccess) {
            Result.success(if (enabled) "Android Always-On VPN lockdown enabled" else "Android Always-On VPN lockdown disabled")
        } else {
            Result.failure(IllegalStateException(res.stderr.ifBlank { "Always-On VPN lockdown update failed" }))
        }
    }

    suspend fun flushDnsCache(tier: PrivilegeTier): Result<String> {
        if (tier != PrivilegeTier.ROOT) {
            return Result.failure(IllegalStateException("Flushing Android resolver cache requires Root."))
        }
        val res = privilegeController.execPrivileged(PrivilegedCommandBuilder.buildFlushDnsCommand(), tier)
        return if (res.isSuccess) {
            Result.success("Flushed Android DNS resolver cache")
        } else {
            Result.failure(IllegalStateException(res.stderr.ifBlank { "DNS cache flush failed" }))
        }
    }

    suspend fun setRootHostsBlocker(enabled: Boolean, tier: PrivilegeTier): Result<String> {
        if (tier != PrivilegeTier.ROOT) {
            return Result.failure(
                IllegalStateException("System /etc/hosts editing requires Root (Magisk/KernelSU systemless hosts). Use Local DNS Shield on non-root devices.")
            )
        }
        val detectRes = privilegeController.execPrivileged(
            PrivilegedCommandBuilder.buildDetectHostsPathCommand(),
            tier
        )
        val targetPath = detectRes.stdout.trim().ifBlank { "/system/etc/hosts" }
        val readRes = privilegeController.execPrivileged("cat '$targetPath'", tier)
        val originalText = if (readRes.isSuccess) readRes.stdout else "127.0.0.1 localhost\n::1 ip6-localhost\n"
        val updatedText = if (enabled) {
            TrackerBlocklist.buildEnabledHostsContent(originalText)
        } else {
            TrackerBlocklist.stripVeilBlocks(originalText)
        }

        val tmpFile = File(context.cacheDir, "veil_hosts_stage.tmp")
        tmpFile.writeText(updatedText, Charsets.UTF_8)
        val installCmd = buildString {
            if (targetPath == "/system/etc/hosts") {
                append("(mount -o rw,remount /system 2>/dev/null || mount -o rw,remount / 2>/dev/null || true) && ")
            }
            append("cp '${tmpFile.absolutePath}' '$targetPath' && chmod 644 '$targetPath'")
        }
        val writeRes = privilegeController.execPrivileged(installCmd, tier)
        tmpFile.delete()

        return if (writeRes.isSuccess) {
            snapshotStore.update { it.copy(hostsModified = enabled, hostsTargetPath = targetPath) }
            Result.success(if (enabled) "Hosts tracker blocker enabled ($targetPath)" else "Veil hosts entries removed")
        } else {
            Result.failure(
                IllegalStateException(
                    "Failed to write $targetPath (enable Magisk Systemless Hosts module if /system is read-only): ${writeRes.stderr}"
                )
            )
        }
    }

    suspend fun isRootHostsActive(tier: PrivilegeTier): Boolean {
        if (tier != PrivilegeTier.ROOT) return false
        val pathRes = privilegeController.execPrivileged(PrivilegedCommandBuilder.buildDetectHostsPathCommand(), tier)
        val path = pathRes.stdout.trim().ifBlank { return false }
        val res = privilegeController.execPrivileged("grep -F '${TrackerBlocklist.START_MARKER}' '$path'", tier)
        return res.isSuccess && res.stdout.contains(TrackerBlocklist.START_MARKER)
    }

    suspend fun setRootKillSwitch(
        enabled: Boolean,
        vpnInterface: String?,
        lanExclusion: Boolean,
        customLanCidrs: List<String>,
        tier: PrivilegeTier,
        vpnAppUidOverride: Int? = null
    ): Result<String> {
        if (tier != PrivilegeTier.ROOT) {
            return Result.failure(
                IllegalStateException("iptables Kill Switch requires Root. On non-root Android, enable 'Block connections without VPN' in System VPN Settings.")
            )
        }
        var exemptedUid: Int? = null
        val cmd = if (enabled) {
            val iface = vpnInterface?.takeIf(String::isNotBlank)
                ?: return Result.failure(IllegalStateException("No active VPN tunnel interface detected; connect your VPN before enabling Kill Switch."))
            val (_, detectedUid) = detectActiveVpnUid(tier, vpnAppUidOverride)
            exemptedUid = detectedUid
            PrivilegedCommandBuilder.buildKillSwitchEnableCommand(
                vpnInterface = iface,
                lanExclusion = lanExclusion,
                customLanCidrs = customLanCidrs,
                vpnAppUid = exemptedUid
            )
        } else {
            PrivilegedCommandBuilder.buildKillSwitchDisableCommand()
        }
        val res = privilegeController.execPrivileged(cmd, tier)
        return if (res.isSuccess) {
            snapshotStore.update { it.copy(killSwitchApplied = enabled) }
            val uidNote = exemptedUid?.let { ", VPN UID $it exempted" } ?: ""
            Result.success(
                if (enabled) "iptables Kill Switch active (VEIL_KS on $vpnInterface$uidNote)"
                else "iptables Kill Switch disabled"
            )
        } else {
            Result.failure(IllegalStateException(res.stderr.ifBlank { "iptables Kill Switch command failed" }))
        }
    }

    suspend fun setRootIpv6Guard(enabled: Boolean, vpnInterface: String?, tier: PrivilegeTier): Result<String> {
        if (tier != PrivilegeTier.ROOT) {
            return Result.failure(IllegalStateException("ip6tables IPv6 Guard requires Root."))
        }
        val cmd = if (enabled) {
            PrivilegedCommandBuilder.buildIpv6GuardEnableCommand(vpnInterface)
        } else {
            PrivilegedCommandBuilder.buildIpv6GuardDisableCommand()
        }
        val res = privilegeController.execPrivileged(cmd, tier)
        return if (res.isSuccess) {
            snapshotStore.update { it.copy(ipv6GuardApplied = enabled) }
            Result.success(if (enabled) "ip6tables IPv6 Leak Guard enabled" else "ip6tables IPv6 Leak Guard disabled")
        } else {
            Result.failure(IllegalStateException(res.stderr.ifBlank { "ip6tables command failed" }))
        }
    }

    suspend fun setRootWebRtcBlock(enabled: Boolean, tier: PrivilegeTier): Result<String> {
        if (tier != PrivilegeTier.ROOT) {
            return Result.failure(IllegalStateException("System WebRTC UDP block requires Root. Veil's Shielded Browser blocks WebRTC without root."))
        }
        val cmd = if (enabled) {
            PrivilegedCommandBuilder.buildWebRtcUdpBlockEnableCommand()
        } else {
            PrivilegedCommandBuilder.buildWebRtcUdpBlockDisableCommand()
        }
        val res = privilegeController.execPrivileged(cmd, tier)
        return if (res.isSuccess) {
            snapshotStore.update { it.copy(webrtcBlockApplied = enabled) }
            Result.success(if (enabled) "WebRTC STUN/TURN UDP ports blocked" else "WebRTC UDP block removed")
        } else {
            Result.failure(IllegalStateException(res.stderr.ifBlank { "WebRTC iptables command failed" }))
        }
    }

    suspend fun restoreAllDefaults(tier: PrivilegeTier): List<String> {
        val notes = mutableListOf<String>()
        val snap = snapshotStore.load()
        if (tier == PrivilegeTier.ROOT) {
            setRootKillSwitch(false, null, true, emptyList(), tier).onSuccess { notes.add(it) }
            setRootIpv6Guard(false, null, tier).onSuccess { notes.add(it) }
            setRootWebRtcBlock(false, tier).onSuccess { notes.add(it) }
            setRootHostsBlocker(false, tier).onSuccess { notes.add(it) }
            flushDnsCache(tier).onSuccess { notes.add(it) }
        }
        if (tier != PrivilegeTier.STANDARD) {
            restoreTimezone(tier).onSuccess { notes.add(it) }
            if (snap.originalLocationMode != null) {
                setLocationGuard(block = snap.originalLocationMode == 0, tier = tier).onSuccess { notes.add(it) }
            }
            if (snap.originalPrivateDnsMode != null) {
                setPrivateDns(snap.originalPrivateDnsMode, snap.originalPrivateDnsSpecifier, tier).onSuccess { notes.add(it) }
            }
            if (snap.originalWifiScanAlways != null || snap.originalBleScanAlways != null) {
                setBackgroundScanningGuard(block = false, tier = tier).onSuccess { notes.add(it) }
            }
            if (snap.originalAlwaysOnLockdown != null) {
                setAlwaysOnVpnLockdown(snap.originalAlwaysOnLockdown, tier).onSuccess { notes.add(it) }
            }
        }
        snapshotStore.clear()
        if (notes.isEmpty()) {
            notes.add("Reset Veil settings and cleared snapshots.")
        }
        return notes
    }

    private fun readGlobalInt(key: String): Int? = runCatching {
        Settings.Global.getInt(context.contentResolver, key)
    }.getOrNull()

    private fun readGlobalString(key: String): String? = runCatching {
        Settings.Global.getString(context.contentResolver, key)?.trim()
    }.getOrNull()

    private fun readSecureInt(key: String): Int? = runCatching {
        Settings.Secure.getInt(context.contentResolver, key)
    }.getOrNull()

    private fun readSecureString(key: String): String? = runCatching {
        Settings.Secure.getString(context.contentResolver, key)?.trim()
    }.getOrNull()

    private fun normalizePrivateDnsMode(raw: String?): String = when (raw?.trim()?.lowercase()) {
        "off" -> "off"
        "opportunistic", null, "", "null" -> "automatic"
        "hostname" -> "hostname"
        else -> raw.trim().lowercase()
    }

    private fun parseKeyValueLines(stdout: String): Map<String, String> =
        stdout.lineSequence()
            .mapNotNull { line ->
                val idx = line.indexOf('=')
                if (idx <= 0) null else line.substring(0, idx).trim() to line.substring(idx + 1).trim()
            }
            .toMap()

    companion object {
        fun probeDotPort853(hostname: String, timeoutMs: Int = 3_500): Boolean = runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress(hostname.trim(), 853), timeoutMs)
                true
            }
        }.getOrDefault(false)
    }
}
