package dev.veil.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material.icons.filled.Upload
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.veil.android.core.PrivilegeTier
import dev.veil.android.core.UpdateChecker
import dev.veil.android.core.VeilConfig
import dev.veil.android.platform.AndroidSettingsNavigator
import dev.veil.android.state.VeilUiState
import dev.veil.android.ui.theme.VeilColors

@Composable
fun AdvancedScreen(
    state: VeilUiState,
    onRequestShizuku: () -> Unit,
    onReprobePrivileges: () -> Unit,
    onUpdateConfig: ((VeilConfig) -> VeilConfig) -> Unit,
    onAddBlockedDomain: (String) -> Unit,
    onAddAllowedDomain: (String) -> Unit,
    onRemoveCustomDomain: (String) -> Unit,
    onExportConfigJson: () -> String,
    onImportConfigJson: (String) -> Result<Unit>,
    onCheckUpdates: () -> Unit,
    onRestoreAllDefaults: () -> Unit,
    onClearActivityLog: () -> Unit
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current

    var proxyInput by remember(state.config.proxyUrl) { mutableStateOf(state.config.proxyUrl) }
    var dohUrlInput by remember(state.config.localDnsDohUrl) { mutableStateOf(state.config.localDnsDohUrl) }
    var upstreamDnsInput by remember(state.config.upstreamDnsServer) { mutableStateOf(state.config.upstreamDnsServer) }
    var customCidrsInput by remember(state.config.customLanCidrs) {
        mutableStateOf(state.config.customLanCidrs.joinToString(", "))
    }
    var vpnUidInput by remember(state.config.vpnAppUidOverride) {
        mutableStateOf(state.config.vpnAppUidOverride?.toString() ?: "")
    }
    var customDomainInput by remember { mutableStateOf("") }
    var showImportDialog by remember { mutableStateOf(false) }
    var importText by remember { mutableStateOf("") }
    var showRestoreDialog by remember { mutableStateOf(false) }
    var logExpanded by remember { mutableStateOf(true) }
    var logFilter by remember { mutableStateOf("ALL") }

    if (showImportDialog) {
        AlertDialog(
            onDismissRequest = { showImportDialog = false },
            title = { Text("Import Veil Config JSON") },
            text = {
                OutlinedTextField(
                    value = importText,
                    onValueChange = { importText = it },
                    label = { Text("Paste exported JSON") },
                    minLines = 5,
                    maxLines = 10,
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                Button(onClick = {
                    val res = onImportConfigJson(importText)
                    if (res.isSuccess) {
                        showImportDialog = false
                        importText = ""
                    }
                }) { Text("Import") }
            },
            dismissButton = {
                TextButton(onClick = { showImportDialog = false }) { Text("Cancel") }
            }
        )
    }

    if (showRestoreDialog) {
        AlertDialog(
            onDismissRequest = { showRestoreDialog = false },
            title = { Text("Restore All Defaults?") },
            text = {
                Text(
                    "Removes all Veil iptables chains (VEIL_KS, VEIL_V6, VEIL_WEBRTC), strips Veil entries " +
                        "from hosts, stops Local DNS Shield, restores snapshotted timezone/location/Private DNS/scanning settings, " +
                        "and resets configuration to defaults."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showRestoreDialog = false
                        onRestoreAllDefaults()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = VeilColors.Offline)
                ) { Text("Restore Defaults") }
            },
            dismissButton = {
                TextButton(onClick = { showRestoreDialog = false }) { Text("Cancel") }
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
        // Privilege tier & Shizuku / Root setup
        SectionCard(title = "Privilege Mode & Elevation") {
            Text(
                text = "Active tier: ${state.capabilities.privilegeTier.label}",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Bold
            )
            if (state.detectedVpnAppPkg != null || state.detectedVpnAppUid != null) {
                Text(
                    text = "Detected VPN App: ${state.detectedVpnAppPkg ?: "unknown"} (UID ${state.detectedVpnAppUid ?: "?"})",
                    style = MaterialTheme.typography.labelSmall,
                    color = VeilColors.Protected
                )
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = when (state.capabilities.privilegeTier) {
                    PrivilegeTier.ROOT ->
                        "Full kernel parity active: auto timezone sync, programmatic Private DNS, Wi-Fi/BLE scan guard, OS location toggle, systemless /etc/hosts, VPN-UID-safe iptables kill switch, IPv6 guard, WebRTC UDP block, and DNS cache flush."
                    PrivilegeTier.SHIZUKU ->
                        "Zero-root ADB shell connected: auto timezone sync, programmatic Private DNS (DoT), Wi-Fi/BLE background scan guard, Always-On VPN lockdown, and OS location guard are unlocked."
                    PrivilegeTier.STANDARD ->
                        "Running in stock non-root mode: live leak monitoring, 6-point Self-Test, hardened Shielded Browser, Home Screen widget, and encrypted DoH Local DNS Shield are ready. Connect Shizuku (wireless ADB) to unlock automatic timezone sync & Private DNS without root."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onReprobePrivileges, shape = RoundedCornerShape(10.dp)) {
                    Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Re-Probe")
                }
                if (state.capabilities.privilegeTier == PrivilegeTier.STANDARD) {
                    Button(
                        onClick = {
                            if (state.shizukuInstalledOrRunning) {
                                onRequestShizuku()
                            } else {
                                AndroidSettingsNavigator.openShizukuOrGuide(context)
                            }
                        },
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Icon(Icons.Filled.Security, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (state.shizukuInstalledOrRunning) "Grant Shizuku" else "Setup Shizuku")
                    }
                }
            }
        }

        // Shielded Browser hardening toggles
        SectionCard(title = "Shielded Browser Hardening") {
            ToggleRow(
                title = "Spoof JS Timezone & Date Strings",
                subtitle = "Overrides Intl.DateTimeFormat, getTimezoneOffset(), and Date.toString()",
                checked = state.config.browserAlignTimezone,
                enabled = true,
                onCheckedChange = { on -> onUpdateConfig { it.copy(browserAlignTimezone = on) } }
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 2.dp))
            ToggleRow(
                title = "Align Browser Locale & Accept-Language",
                subtitle = "Matches VPN country BCP-47 locale tag",
                checked = state.config.browserAlignLocale,
                enabled = true,
                onCheckedChange = { on -> onUpdateConfig { it.copy(browserAlignLocale = on) } }
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 2.dp))
            ToggleRow(
                title = "Anti-Fingerprinting Shield",
                subtitle = "Canvas/WebGL noise + clamp hardwareConcurrency & deviceMemory",
                checked = state.config.browserAntiFingerprint,
                enabled = true,
                onCheckedChange = { on -> onUpdateConfig { it.copy(browserAntiFingerprint = on) } }
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 2.dp))
            ToggleRow(
                title = "Strict HTTPS-Only Mode",
                subtitle = "Auto-upgrades http:// links and blocks cleartext subresources",
                checked = state.config.browserHttpsOnly,
                enabled = true,
                onCheckedChange = { on -> onUpdateConfig { it.copy(browserHttpsOnly = on) } }
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 2.dp))
            ToggleRow(
                title = "Generic Mobile User-Agent",
                subtitle = "Masks Android device model string in WebView headers",
                checked = state.config.browserGenericUserAgent,
                enabled = true,
                onCheckedChange = { on -> onUpdateConfig { it.copy(browserGenericUserAgent = on) } }
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 2.dp))
            ToggleRow(
                title = "Block WebRTC & Geolocation APIs",
                subtitle = "Disables RTCPeerConnection and navigator.geolocation",
                checked = state.config.browserBlockWebRtc && state.config.browserBlockGeolocation,
                enabled = true,
                onCheckedChange = { on ->
                    onUpdateConfig { it.copy(browserBlockWebRtc = on, browserBlockGeolocation = on) }
                }
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 2.dp))
            ToggleRow(
                title = "Block Tracker Requests in WebView",
                subtitle = "Intercepts ${state.blocklistRuleCount} domains from active blocklist",
                checked = state.config.browserBlockTrackers,
                enabled = true,
                onCheckedChange = { on -> onUpdateConfig { it.copy(browserBlockTrackers = on) } }
            )
        }

        // Custom Block / Allow Domains
        SectionCard(title = "Custom Domain Rules (Block / Whitelist)") {
            OutlinedTextField(
                value = customDomainInput,
                onValueChange = { customDomainInput = it },
                label = { Text("Domain (e.g. ads.example.com)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        onAddBlockedDomain(customDomainInput)
                        customDomainInput = ""
                    },
                    shape = RoundedCornerShape(10.dp)
                ) { Text("Block Domain") }
                OutlinedButton(
                    onClick = {
                        onAddAllowedDomain(customDomainInput)
                        customDomainInput = ""
                    },
                    shape = RoundedCornerShape(10.dp)
                ) { Text("Allow (Whitelist)") }
            }
            if (state.config.customBlockedDomains.isNotEmpty()) {
                Spacer(modifier = Modifier.height(6.dp))
                Text("Custom Blocked:", style = MaterialTheme.typography.labelSmall, color = VeilColors.Offline)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    state.config.customBlockedDomains.forEach { d ->
                        InputChip(
                            selected = true,
                            onClick = { onRemoveCustomDomain(d) },
                            label = { Text(d, style = MaterialTheme.typography.labelSmall) },
                            trailingIcon = { Icon(Icons.Filled.Close, contentDescription = "Remove", modifier = Modifier.size(14.dp)) }
                        )
                    }
                }
            }
            if (state.config.customAllowedDomains.isNotEmpty()) {
                Spacer(modifier = Modifier.height(6.dp))
                Text("Custom Whitelisted (always allowed):", style = MaterialTheme.typography.labelSmall, color = VeilColors.Protected)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    state.config.customAllowedDomains.forEach { d ->
                        InputChip(
                            selected = true,
                            onClick = { onRemoveCustomDomain(d) },
                            label = { Text(d, style = MaterialTheme.typography.labelSmall) },
                            trailingIcon = { Icon(Icons.Filled.Close, contentDescription = "Remove", modifier = Modifier.size(14.dp)) }
                        )
                    }
                }
            }
        }

        // Lookup Proxy, DoH & LAN / Alerts settings
        SectionCard(title = "Network, DoH Upstream, Alerts & LAN Exclusions") {
            ToggleRow(
                title = "Real-Time Leak Alert Notifications",
                subtitle = "High-priority alerts on VPN drop, exit country change, or TZ drift",
                checked = state.config.alertNotificationsEnabled,
                enabled = true,
                onCheckedChange = { on -> onUpdateConfig { it.copy(alertNotificationsEnabled = on) } }
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
            ToggleRow(
                title = "Start Monitor Service on Boot",
                subtitle = "Automatically restore Veil status bar monitoring after reboot",
                checked = state.config.monitorOnBoot,
                enabled = true,
                onCheckedChange = { on -> onUpdateConfig { it.copy(monitorOnBoot = on) } }
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
            ToggleRow(
                title = "Encrypt Local DNS Shield with DoH (RFC 8484)",
                subtitle = "Sends upstream queries over HTTPS instead of plain UDP 53",
                checked = state.config.localDnsUseDoh,
                enabled = true,
                onCheckedChange = { on -> onUpdateConfig { it.copy(localDnsUseDoh = on) } }
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf(
                    "Cloudflare" to "https://1.1.1.1/dns-query",
                    "Quad9" to "https://dns.quad9.net/dns-query",
                    "AdGuard" to "https://dns.adguard-dns.com/dns-query",
                    "Mullvad" to "https://dns.mullvad.net/dns-query"
                ).forEach { (label, url) ->
                    FilterChip(
                        selected = dohUrlInput == url,
                        onClick = { dohUrlInput = url },
                        label = { Text(label, style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }
            OutlinedTextField(
                value = dohUrlInput,
                onValueChange = { dohUrlInput = it },
                label = { Text("DoH Endpoint URL (https://...)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(6.dp))
            OutlinedTextField(
                value = upstreamDnsInput,
                onValueChange = { upstreamDnsInput = it },
                label = { Text("Fallback UDP Upstream IPv4 (default 1.1.1.1)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))
            ToggleRow(
                title = "Use Proxy for Exit IP Lookups",
                subtitle = "Route Veil IP probes through local SOCKS5/HTTP proxy (e.g. v2ray/Clash)",
                checked = state.config.useLookupProxy,
                enabled = true,
                onCheckedChange = { on -> onUpdateConfig { it.copy(useLookupProxy = on) } }
            )
            OutlinedTextField(
                value = proxyInput,
                onValueChange = { proxyInput = it },
                label = { Text("Proxy URL (e.g. socks5://127.0.0.1:10808)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(8.dp))
            ToggleRow(
                title = "Kill Switch LAN Exclusion (RFC 1918)",
                subtitle = "Keep local printers, Syncthing, and LAN subnets reachable",
                checked = state.config.lanExclusion,
                enabled = true,
                onCheckedChange = { on -> onUpdateConfig { it.copy(lanExclusion = on) } }
            )
            OutlinedTextField(
                value = customCidrsInput,
                onValueChange = { customCidrsInput = it },
                label = { Text("Custom LAN CIDRs (comma-separated)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(6.dp))
            OutlinedTextField(
                value = vpnUidInput,
                onValueChange = { vpnUidInput = it },
                label = { Text("Root Kill Switch VPN App UID Override (optional, auto-detected)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(8.dp))
            Button(
                onClick = {
                    val cidrs = customCidrsInput.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                    val uidVal = vpnUidInput.trim().takeIf { it.isNotEmpty() }?.toIntOrNull()
                    onUpdateConfig {
                        it.copy(
                            proxyUrl = proxyInput.trim(),
                            localDnsDohUrl = dohUrlInput.trim().ifEmpty { "https://1.1.1.1/dns-query" },
                            upstreamDnsServer = upstreamDnsInput.trim().ifEmpty { "1.1.1.1" },
                            customLanCidrs = cidrs,
                            vpnAppUidOverride = uidVal
                        )
                    }
                },
                shape = RoundedCornerShape(10.dp)
            ) {
                Text("Save Network Settings")
            }
        }

        // Provider Cascade Order
        SectionCard(title = "IP Provider Priority Order") {
            val order = state.config.providerOrder
            order.forEachIndexed { idx, provider ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "${idx + 1}. $provider",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(
                        enabled = idx > 0,
                        onClick = {
                            val next = order.toMutableList()
                            next.add(idx - 1, next.removeAt(idx))
                            onUpdateConfig { it.copy(providerOrder = next) }
                        }
                    ) {
                        Icon(Icons.Filled.ArrowUpward, contentDescription = "Move up", modifier = Modifier.size(18.dp))
                    }
                    IconButton(
                        enabled = idx < order.lastIndex,
                        onClick = {
                            val next = order.toMutableList()
                            next.add(idx + 1, next.removeAt(idx))
                            onUpdateConfig { it.copy(providerOrder = next) }
                        }
                    ) {
                        Icon(Icons.Filled.ArrowDownward, contentDescription = "Move down", modifier = Modifier.size(18.dp))
                    }
                }
            }
        }

        // Config Backup, Updates & Restore Defaults
        SectionCard(title = "Config, Updates & Recovery (v${UpdateChecker.APP_VERSION})") {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { clipboard.setText(AnnotatedString(onExportConfigJson())) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Copy JSON")
                }
                OutlinedButton(
                    onClick = { showImportDialog = true },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Filled.Upload, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Import JSON")
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = onCheckUpdates,
                    enabled = !state.isCheckingUpdate,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Filled.SystemUpdate, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(if (state.isCheckingUpdate) "Checking..." else "Check Updates")
                }
                if (state.updateResult?.updateAvailable == true) {
                    Button(
                        onClick = { AndroidSettingsNavigator.openUrl(context, state.updateResult.releaseUrl) },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Icon(Icons.AutoMirrored.Filled.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("v${state.updateResult.latestVersion}")
                    }
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedButton(
                onClick = { showRestoreDialog = true },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, VeilColors.Offline)
            ) {
                Icon(Icons.Filled.DeleteForever, contentDescription = null, tint = VeilColors.Offline, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text("Restore All System Defaults", color = VeilColors.Offline)
            }
        }

        // Collapsible filterable Activity Log
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
        ) {
            Column(modifier = Modifier.padding(14.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Activity Log (${state.activityLog.size})",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = onClearActivityLog) { Text("Clear") }
                    IconButton(onClick = { logExpanded = !logExpanded }) {
                        Icon(
                            if (logExpanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                            contentDescription = "Toggle log"
                        )
                    }
                }

                if (logExpanded) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("ALL", "INFO", "WARN", "ERROR").forEach { lvl ->
                            FilterChip(
                                selected = logFilter == lvl,
                                onClick = { logFilter = lvl },
                                label = { Text(lvl, style = MaterialTheme.typography.labelSmall) }
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    val filtered = state.activityLog
                        .filter { logFilter == "ALL" || it.level == logFilter }
                        .take(40)
                    if (filtered.isEmpty()) {
                        Text(
                            text = "No matching events yet.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        filtered.forEach { entry ->
                            val color = when (entry.level) {
                                "ERROR" -> VeilColors.Offline
                                "WARN" -> VeilColors.Partial
                                else -> MaterialTheme.colorScheme.onSurface
                            }
                            Text(
                                text = "[${entry.timestampUtc}] ${entry.category}: ${entry.message}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = color,
                                modifier = Modifier.padding(vertical = 2.dp)
                            )
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))
    }
}
