package dev.veil.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.CleaningServices
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.LocationOff
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.veil.android.core.BlocklistManager
import dev.veil.android.core.PresetMode
import dev.veil.android.core.PrivilegeTier
import dev.veil.android.platform.AndroidSettingsNavigator
import dev.veil.android.service.VeilDnsVpnService
import dev.veil.android.state.VeilUiState
import dev.veil.android.ui.components.ErrorBannerCard
import dev.veil.android.ui.components.HealthPillGrid
import dev.veil.android.ui.components.InfoBannerCard
import dev.veil.android.ui.components.ParityRowCard
import dev.veil.android.ui.components.ShieldBanner
import dev.veil.android.ui.theme.VeilColors

@Composable
fun ShieldScreen(
    state: VeilUiState,
    onApplyPreset: (PresetMode) -> Unit,
    onRefreshExit: () -> Unit,
    onSyncTimezone: () -> Unit,
    onPause15Min: () -> Unit,
    onExtendPause: () -> Unit,
    onResume: () -> Unit,
    onToggleAutoSyncTz: (Boolean) -> Unit,
    onToggleMonitorNotif: (Boolean) -> Unit,
    onToggleLocalDnsVpn: (Boolean) -> Unit,
    onSetPrivateDns: (String, String?) -> Unit,
    onToggleBackgroundScanGuard: (Boolean) -> Unit,
    onToggleAlwaysOnLockdown: (Boolean) -> Unit,
    onFlushDnsCache: () -> Unit,
    onSyncBlocklistPreset: (String) -> Unit,
    onAddBlockedDomain: (String) -> Unit,
    onAddAllowedDomain: (String) -> Unit,
    onGetLaunchableApps: () -> List<Pair<String, String>>,
    onSaveBypassApps: (List<String>) -> Unit,
    onToggleRootHosts: (Boolean) -> Unit,
    onToggleRootKillSwitch: (Boolean) -> Unit,
    onToggleRootIpv6: (Boolean) -> Unit,
    onToggleRootWebRtc: (Boolean) -> Unit,
    onToggleLocationGuard: (Boolean) -> Unit,
    onFixAction: (String) -> Unit,
    onDismissError: () -> Unit,
    onDismissInfo: () -> Unit
) {
    val context = LocalContext.current
    var showVpnConflictDialog by remember { mutableStateOf(false) }
    var showBypassPicker by remember { mutableStateOf(false) }
    var queryLogExpanded by remember { mutableStateOf(false) }

    if (showVpnConflictDialog) {
        AlertDialog(
            onDismissRequest = { showVpnConflictDialog = false },
            title = { Text("Another VPN is Active") },
            text = {
                Text(
                    "Android only allows one active VpnService at a time. Starting Veil Local DNS Shield " +
                        "will disconnect your current VPN (${state.activeVpnInterface ?: "tun"}).\n\n" +
                        "To keep your existing VPN connected, leave Local DNS Shield OFF and use Private DNS (DoT) below or Veil's Shielded Browser."
                )
            },
            confirmButton = {
                Button(onClick = {
                    showVpnConflictDialog = false
                    onToggleLocalDnsVpn(true)
                }) {
                    Text("Switch to Veil DNS Shield")
                }
            },
            dismissButton = {
                TextButton(onClick = { showVpnConflictDialog = false }) {
                    Text("Keep My VPN")
                }
            }
        )
    }

    if (showBypassPicker) {
        val apps = remember { onGetLaunchableApps() }
        val selected = remember(state.config.localDnsBypassApps) {
            mutableStateListOf<String>().apply { addAll(state.config.localDnsBypassApps) }
        }
        AlertDialog(
            onDismissRequest = { showBypassPicker = false },
            title = { Text("Local DNS Shield — App Bypass (${selected.size})") },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 360.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    Text(
                        text = "Checked apps bypass Veil Local DNS Shield (useful for banking or local LAN apps).",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(bottom = 8.dp)
                    )
                    apps.forEach { (label, pkg) ->
                        val isChecked = pkg in selected
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    if (isChecked) selected.remove(pkg) else selected.add(pkg)
                                }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = isChecked,
                                onCheckedChange = { checked ->
                                    if (checked && pkg !in selected) selected.add(pkg)
                                    else if (!checked) selected.remove(pkg)
                                }
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(label, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(pkg, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    showBypassPicker = false
                    onSaveBypassApps(selected.toList())
                }) { Text("Save Bypass List") }
            },
            dismissButton = {
                TextButton(onClick = { showBypassPicker = false }) { Text("Cancel") }
            }
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Preset strip
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = "Preset:",
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold
            )
            FilterChip(
                selected = state.config.preset == PresetMode.STANDARD.id,
                onClick = { onApplyPreset(PresetMode.STANDARD) },
                label = { Text("Standard") }
            )
            FilterChip(
                selected = state.config.preset == PresetMode.STRICT.id,
                onClick = { onApplyPreset(PresetMode.STRICT) },
                label = { Text("Strict") }
            )
            Spacer(modifier = Modifier.weight(1f))
            if (state.pausedRemainingSec == 0) {
                OutlinedButton(
                    onClick = onPause15Min,
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Filled.Pause, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Pause 15m")
                }
            }
        }

        ShieldBanner(
            state = state.shieldState,
            title = state.shieldTitle,
            subtitle = state.shieldSubtitle,
            paused = state.pausedRemainingSec > 0,
            onResumeClick = onResume,
            onExtendPauseClick = onExtendPause
        )

        state.errorMessage?.let { err ->
            ErrorBannerCard(message = err, onRetry = onRefreshExit, onDismiss = onDismissError)
        }
        state.infoBanner?.let { msg ->
            InfoBannerCard(message = msg, onDismiss = onDismissInfo)
        }

        ParityRowCard(
            exitInfo = state.exitInfo,
            activeOsTz = state.activeOsTz,
            timezoneMatches = state.timezoneMatches,
            networkTransport = state.networkTransport,
            isRefreshing = state.isRefreshingExit,
            canAutoSyncTz = state.capabilities.canAutoSyncTimezone,
            onRefreshClick = onRefreshExit,
            onSyncTzClick = onSyncTimezone
        )

        Text(
            text = "Layer Health",
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.primary
        )
        HealthPillGrid(
            pills = state.healthPills,
            onPillClick = { pill -> pill.fixAction?.let(onFixAction) }
        )

        // Private DNS (DoT) Quick Switcher — works alongside ANY VPN!
        SectionCard(title = "Encrypted Private DNS (DoT — Works Alongside Any VPN)") {
            val activeSpec = state.capabilities.privateDnsSpecifier
            val activeMode = state.capabilities.privateDnsMode
            Text(
                text = if (activeMode == "hostname" && activeSpec.isNotBlank()) {
                    "Active: $activeSpec (Strict DoT)"
                } else {
                    "Active mode: $activeMode — select a DoT provider for encrypted DNS + tracker blocking without using the VPN slot."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(6.dp))
            val dotPresets = listOf(
                "Cloudflare" to "one.one.one.one",
                "AdGuard Ads" to "dns.adguard-dns.com",
                "Mullvad Ads" to "adblock.dns.mullvad.net",
                "Quad9" to "dns.quad9.net"
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                dotPresets.forEach { (label, host) ->
                    FilterChip(
                        selected = activeMode == "hostname" && activeSpec.equals(host, ignoreCase = true),
                        onClick = { onSetPrivateDns("hostname", host) },
                        label = { Text(label, style = MaterialTheme.typography.labelSmall) }
                    )
                }
                FilterChip(
                    selected = activeMode == "automatic",
                    onClick = { onSetPrivateDns("opportunistic", null) },
                    label = { Text("Auto", style = MaterialTheme.typography.labelSmall) }
                )
            }
        }

        // System-Wide Protections Card
        SectionCard(title = "System-Wide Protections (${state.capabilities.privilegeTier.label})") {
            ToggleRow(
                title = "Auto-Sync Android Timezone",
                subtitle = if (state.capabilities.canAutoSyncTimezone) {
                    "Automatically align OS timezone when VPN exit changes"
                } else {
                    "Requires Shizuku or Root — tap Sync TZ above for Settings shortcut"
                },
                checked = state.config.autoSyncTz,
                enabled = state.capabilities.canAutoSyncTimezone,
                onCheckedChange = onToggleAutoSyncTz
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

            ToggleRow(
                title = "Wi-Fi & BLE Background Scanning Guard",
                subtitle = if (state.capabilities.canToggleBackgroundScanning) {
                    "Disables hidden Wi-Fi/Bluetooth BSSID location scanning"
                } else {
                    "Requires Shizuku or Root — prevents background geolocation leaks"
                },
                checked = state.privacyHygiene?.wifiScanAlwaysEnabled == false &&
                    state.privacyHygiene.bleScanAlwaysEnabled == false,
                enabled = state.capabilities.canToggleBackgroundScanning && !state.isBusyAction,
                onCheckedChange = onToggleBackgroundScanGuard
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

            ToggleRow(
                title = "OS Location Service Guard",
                subtitle = if (state.capabilities.canToggleLocation) {
                    "Disable Android Location Services to prevent Wi-Fi/GPS leaks"
                } else {
                    "Requires Shizuku or Root — use Location shortcut below"
                },
                checked = state.osLocationEnabled == false,
                enabled = state.capabilities.canToggleLocation && !state.isBusyAction,
                onCheckedChange = onToggleLocationGuard
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

            if (state.capabilities.canConfigurePrivateDns && state.privacyHygiene?.alwaysOnVpnApp != null) {
                ToggleRow(
                    title = "Android Always-On VPN Lockdown",
                    subtitle = "Block all non-VPN traffic for ${state.privacyHygiene.alwaysOnVpnApp} (OS native kill switch)",
                    checked = state.privacyHygiene.alwaysOnVpnLockdown == true,
                    enabled = !state.isBusyAction,
                    onCheckedChange = onToggleAlwaysOnLockdown
                )
                HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
            }

            ToggleRow(
                title = "Persistent Shield Notification",
                subtitle = "Live status bar monitor with Refresh / Pause / Sync TZ actions",
                checked = state.config.monitorNotificationEnabled,
                enabled = true,
                onCheckedChange = onToggleMonitorNotif
            )
        }

        // Local DNS Shield (Opt-In VpnService) + Blocklists + App Bypass + Live Query Log
        SectionCard(title = "Veil Local DNS Shield (DoH + IPv4/IPv6 Sinkhole)") {
            ToggleRow(
                title = "Enable Local DNS Shield (Opt-In VpnService)",
                subtitle = when {
                    state.localDnsVpnActive ->
                        "Active (${if (state.config.localDnsUseDoh) "Encrypted DoH" else "UDP"}) • Blocked ${state.localDnsBlockedCount} • ${state.blocklistRuleCount} rules"
                    state.thirdPartyVpnActive ->
                        "Another VPN (${state.activeVpnInterface ?: "tun"}) is active — keep OFF to avoid replacing it"
                    else ->
                        "Device-wide IPv4+IPv6 encrypted DoH + tracker blocking (${state.blocklistRuleCount} rules, zero root)"
                },
                checked = state.localDnsVpnActive,
                enabled = true,
                onCheckedChange = { wantOn ->
                    if (wantOn && state.thirdPartyVpnActive) {
                        showVpnConflictDialog = true
                    } else {
                        onToggleLocalDnsVpn(wantOn)
                    }
                }
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "Blocklist Feed (${state.blocklistRuleCount} active domains — also protects Shielded Browser):",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(4.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                BlocklistManager.PRESETS.forEach { preset ->
                    FilterChip(
                        selected = state.config.activeBlocklistPreset == preset.id,
                        enabled = !state.isSyncingBlocklist,
                        onClick = { onSyncBlocklistPreset(preset.id) },
                        label = { Text(preset.label, style = MaterialTheme.typography.labelSmall) }
                    )
                }
                if (state.isSyncingBlocklist) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                }
            }
            Spacer(modifier = Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = { showBypassPicker = true },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Filled.Apps, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("App Bypass (${state.config.localDnsBypassApps.size})", maxLines = 1)
                }
                OutlinedButton(
                    onClick = { queryLogExpanded = !queryLogExpanded },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(
                        if (queryLogExpanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Query Log (${state.recentDnsQueries.size})", maxLines = 1)
                }
            }

            if (queryLogExpanded) {
                Spacer(modifier = Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "Recent DNS Queries (tap Allow/Block)",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = { VeilDnsVpnService.clearQueryLog() }) { Text("Clear") }
                }
                if (state.recentDnsQueries.isEmpty()) {
                    Text(
                        text = "Enable Local DNS Shield to inspect live device DNS queries.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    state.recentDnsQueries.take(25).forEach { q ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = if (q.blocked) "BLOCK" else q.upstream,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = if (q.blocked) VeilColors.Offline else VeilColors.Protected,
                                modifier = Modifier.width(46.dp)
                            )
                            Text(
                                text = "${q.domain} (${q.queryType})",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(
                                onClick = {
                                    if (q.blocked) onAddAllowedDomain(q.domain)
                                    else onAddBlockedDomain(q.domain)
                                }
                            ) {
                                Text(if (q.blocked) "Allow" else "Block", style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }
            }
        }

        // Root-Level Enforcement Card
        SectionCard(title = "Root Enforcement (iptables / Systemless Hosts)") {
            val isRoot = state.capabilities.privilegeTier == PrivilegeTier.ROOT
            if (!isRoot) {
                Text(
                    text = "Grant Root (Magisk / KernelSU) for full kernel-level parity alongside any third-party VPN.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(bottom = 6.dp)
                )
            }
            ToggleRow(
                title = "System /etc/hosts Tracker Blocker",
                subtitle = "Marker-delimited 0.0.0.0 / :: entries (works alongside any VPN)",
                checked = state.rootHostsActive,
                enabled = isRoot && !state.isBusyAction,
                onCheckedChange = onToggleRootHosts
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
            ToggleRow(
                title = "iptables Kill Switch (VEIL_KS — VPN-UID Safe)",
                subtitle = buildString {
                    append("Blocks non-VPN egress, preserves LAN & exempts VPN app outer packets")
                    state.detectedVpnAppUid?.let { append(" (UID $it)") }
                },
                checked = state.rootKillSwitchActive,
                enabled = isRoot && !state.isBusyAction,
                onCheckedChange = onToggleRootKillSwitch
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
            ToggleRow(
                title = "ip6tables IPv6 Leak Guard (VEIL_V6)",
                subtitle = "Drop global unicast IPv6 (2000::/3) outside active VPN interface",
                checked = state.rootIpv6GuardActive,
                enabled = isRoot && !state.isBusyAction,
                onCheckedChange = onToggleRootIpv6
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
            ToggleRow(
                title = "WebRTC STUN/TURN UDP Block",
                subtitle = "Drop UDP 3478, 5349, 19302–19309 across all apps",
                checked = state.rootWebRtcBlocked,
                enabled = isRoot && !state.isBusyAction,
                onCheckedChange = onToggleRootWebRtc
            )
            if (isRoot) {
                Spacer(modifier = Modifier.height(6.dp))
                OutlinedButton(
                    onClick = onFlushDnsCache,
                    enabled = !state.isBusyAction,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Filled.CleaningServices, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Flush Android DNS Resolver Cache")
                }
            }
        }

        // Native Android Privacy Shortcuts
        SectionCard(title = "Android System Privacy Shortcuts") {
            Text(
                text = "On non-root Android, enable 'Always-on VPN' + 'Block connections without VPN' and Private DNS for OS-enforced leak hardening.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { AndroidSettingsNavigator.openVpnSettings(context) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Filled.VpnKey, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("VPN / Kill Switch", maxLines = 1)
                }
                OutlinedButton(
                    onClick = { AndroidSettingsNavigator.openPrivateDnsSettings(context) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Filled.Dns, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Private DNS", maxLines = 1)
                }
            }
            Spacer(modifier = Modifier.height(6.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { AndroidSettingsNavigator.openDateTimeSettings(context) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Filled.Schedule, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Date & Time", maxLines = 1)
                }
                OutlinedButton(
                    onClick = { AndroidSettingsNavigator.openLocationSettings(context) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Filled.LocationOff, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Location", maxLines = 1)
                }
            }
        }

        Spacer(modifier = Modifier.height(8.dp))
    }
}

@Composable
fun SectionCard(
    title: String,
    content: @Composable () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary
            )
            Spacer(modifier = Modifier.height(8.dp))
            content()
        }
    }
}

@Composable
fun ToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                color = if (enabled) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Spacer(modifier = Modifier.width(10.dp))
        Switch(
            checked = checked,
            enabled = enabled,
            onCheckedChange = onCheckedChange
        )
    }
}
