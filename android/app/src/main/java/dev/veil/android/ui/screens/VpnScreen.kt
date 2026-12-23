package dev.veil.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.veil.android.platform.AndroidSettingsNavigator
import dev.veil.android.state.VeilUiState
import dev.veil.android.ui.components.ErrorBannerCard
import dev.veil.android.ui.components.InfoBannerCard
import dev.veil.android.ui.components.MozillaSignInDialog
import dev.veil.android.ui.theme.VeilColors
import dev.veil.android.vpn.BridgeWebSocketTunnel
import dev.veil.android.vpn.MozillaAccount
import dev.veil.android.vpn.VpnConnectionState

@Composable
fun VpnScreen(
    state: VeilUiState,
    onToggleConnect: (Boolean) -> Unit,
    onSelectLocation: (String) -> Unit,
    onProbeSpeeds: () -> Unit,
    onSignedIn: (MozillaAccount) -> Unit,
    onImportToken: (String) -> Unit,
    onSignOut: () -> Unit,
    onToggleBlockTrackers: (Boolean) -> Unit,
    onSaveBridgeUrl: (String) -> Unit,
    onTestBridge: (String) -> Unit,
    onDismissError: () -> Unit,
    onDismissInfo: () -> Unit
) {
    val context = LocalContext.current
    val vpn = state.vpnStatus
    var showSignInDialog by remember { mutableStateOf(false) }
    var showTokenDialog by remember { mutableStateOf(false) }
    var tokenDraft by remember { mutableStateOf("") }
    var bridgeExpanded by remember { mutableStateOf(state.config.vpnBridgeUrl.isNotBlank()) }
    var bridgeDraft by remember(state.config.vpnBridgeUrl) { mutableStateOf(state.config.vpnBridgeUrl) }

    LaunchedEffect(vpn.error) {
        if (
            vpn.error.contains("406") ||
            vpn.error.contains("451") ||
            vpn.error.contains("Bridge", ignoreCase = true)
        ) {
            bridgeExpanded = true
        }
    }

    if (showSignInDialog) {
        MozillaSignInDialog(
            onSignedIn = { acct ->
                showSignInDialog = false
                onSignedIn(acct)
            },
            onDismiss = { showSignInDialog = false }
        )
    }

    if (showTokenDialog) {
        AlertDialog(
            onDismissRequest = { showTokenDialog = false },
            title = { Text("Paste Mozilla Token") },
            text = {
                OutlinedTextField(
                    value = tokenDraft,
                    onValueChange = { tokenDraft = it },
                    label = { Text("64-char hex sessionToken or OAuth JWT") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                Button(onClick = {
                    val tok = tokenDraft.trim()
                    showTokenDialog = false
                    tokenDraft = ""
                    if (tok.isNotEmpty()) onImportToken(tok)
                }) { Text("Save") }
            },
            dismissButton = {
                TextButton(onClick = { showTokenDialog = false }) { Text("Cancel") }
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
        // Hero Power Card
        val isConnected = vpn.state == VpnConnectionState.CONNECTED
        val isConnecting = vpn.state == VpnConnectionState.CONNECTING
        val accentColor = when (vpn.state) {
            VpnConnectionState.CONNECTED -> VeilColors.Protected
            VpnConnectionState.CONNECTING -> VeilColors.Partial
            VpnConnectionState.ERROR -> VeilColors.Offline
            VpnConnectionState.DISCONNECTED -> MaterialTheme.colorScheme.outline
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(2.dp, accentColor),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = when (vpn.state) {
                        VpnConnectionState.CONNECTED -> "Connected — ${vpn.locationName}"
                        VpnConnectionState.CONNECTING -> "Connecting Veil VPN..."
                        VpnConnectionState.ERROR -> "Connection Failed"
                        VpnConnectionState.DISCONNECTED -> "Veil Built-in VPN"
                    },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = when (vpn.state) {
                        VpnConnectionState.CONNECTED -> {
                            val rtt = vpn.rttMs?.let { " • ${it}ms" }.orEmpty()
                            val br = if (vpn.viaBridge) " • Bridge" else ""
                            "Exit IP: ${vpn.exitIp}$rtt$br • Zero-Leak TUN + Blocklist"
                        }
                        VpnConnectionState.ERROR -> vpn.error.ifBlank { "Unable to reach VPN server" }
                        VpnConnectionState.CONNECTING -> "Verifying live encrypted tunnel before switching routes..."
                        VpnConnectionState.DISCONNECTED -> "Free Firefox VPN + Tracker Blocker + Encrypted DoH in one VPN slot."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Button(
                    onClick = { onToggleConnect(!isConnected) },
                    enabled = !isConnecting,
                    shape = RoundedCornerShape(24.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (isConnected) VeilColors.Offline else MaterialTheme.colorScheme.primary
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    if (isConnecting) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Connecting...")
                    } else {
                        Icon(Icons.Filled.PowerSettingsNew, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            if (isConnected) "Disconnect Veil VPN" else "Connect Veil VPN",
                            fontWeight = FontWeight.Bold
                        )
                    }
                }

                // Live transfer & tracker metrics
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "↑ ${formatBytes(vpn.bytesUp)}  ↓ ${formatBytes(vpn.bytesDown)}",
                        style = MaterialTheme.typography.labelMedium
                    )
                    Text(
                        text = "Blocked trackers: ${vpn.blockedTrackers}",
                        style = MaterialTheme.typography.labelMedium,
                        color = VeilColors.Protected
                    )
                }

                // Monthly 50 GB Quota bar
                val quota = vpn.quota
                if (quota != null && quota.limitBytes > 0L) {
                    val usedGb = quota.usedBytes.toDouble() / (1024.0 * 1024.0 * 1024.0)
                    val limGb = quota.limitBytes.toDouble() / (1024.0 * 1024.0 * 1024.0)
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = "Monthly Free Quota: %.2f / %.1f GB".format(usedGb, limGb),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        LinearProgressIndicator(
                            progress = { quota.usedFraction },
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            }
        }

        state.errorMessage?.let { err ->
            ErrorBannerCard(message = err, onRetry = { onToggleConnect(true) }, onDismiss = onDismissError)
        }
        state.infoBanner?.let { msg ->
            InfoBannerCard(message = msg, onDismiss = onDismissInfo)
        }

        // Location Picker Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.Filled.Public, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Exit Location", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Spacer(modifier = Modifier.weight(1f))
                    TextButton(onClick = onProbeSpeeds) {
                        Icon(Icons.Filled.Speed, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Test Speeds")
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    FilterChip(
                        selected = state.config.vpnLocation.equals("fastest", true),
                        onClick = { onSelectLocation("fastest") },
                        label = { Text("⚡ Fastest") }
                    )
                    state.vpnLocations.forEach { loc ->
                        val rttTxt = when {
                            loc.reachable == true && loc.rttMs != null -> " (${loc.rttMs}ms)"
                            loc.reachable == false -> " (Blocked)"
                            else -> ""
                        }
                        FilterChip(
                            selected = state.config.vpnLocation.equals(loc.code, true),
                            onClick = { onSelectLocation(loc.code) },
                            label = { Text("${loc.code} ${loc.name}$rttTxt") }
                        )
                    }
                }
            }
        }

        // Mozilla Account Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.AccountCircle, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Mozilla Account (Free 50 GB/mo)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                }
                Text(
                    text = vpn.accountLabel,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { showSignInDialog = true }) {
                        Text(if (vpn.authenticated) "Switch Account" else "Sign in with Mozilla")
                    }
                    OutlinedButton(onClick = { showTokenDialog = true }) {
                        Text("Paste Token")
                    }
                    if (vpn.authenticated) {
                        TextButton(onClick = onSignOut) { Text("Sign Out") }
                    }
                }
            }
        }

        // Unified Privacy Protection inside VPN
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Zero-Leak Tunnel Protection", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Block Trackers & Ads Inside VPN", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            "Filters every domain via Veil's ${state.blocklistRuleCount}-rule blocklist before leaving the phone.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = state.config.vpnBlockTrackers,
                        onCheckedChange = onToggleBlockTrackers
                    )
                }
                OutlinedButton(
                    onClick = { AndroidSettingsNavigator.openVpnSettings(context) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Filled.VpnKey, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Enable Android Always-On VPN Kill Switch")
                }
            }
        }

        // Optional Cloudflare Worker Bridge (Censorship Resilience)
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { bridgeExpanded = !bridgeExpanded },
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "Cloudflare Bridge (Blocked Networks)",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.weight(1f)
                    )
                    Icon(
                        if (bridgeExpanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                        contentDescription = null
                    )
                }
                if (bridgeExpanded) {
                    Text(
                        text = "Blocked or HTTP 406/451 on mobile data? 1) Tap Copy Worker  2) Deploy free at dash.cloudflare.com → Workers  3) Paste https://<worker>.workers.dev/<key> and tap Save.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = bridgeDraft,
                        onValueChange = { bridgeDraft = it },
                        label = { Text("https://<worker>.workers.dev/<key>") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { onSaveBridgeUrl(bridgeDraft.trim()) }) {
                            Text("Save")
                        }
                        OutlinedButton(onClick = { onTestBridge(bridgeDraft.trim()) }) {
                            Text("Test")
                        }
                        OutlinedButton(onClick = {
                            val (key, js) = BridgeWebSocketTunnel.generateWorkerJs()
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cm.setPrimaryClip(ClipData.newPlainText("Veil Cloudflare Worker", js))
                            onSaveBridgeUrl(bridgeDraft.trim())
                            onTestBridge("copied:$key")
                        }) {
                            Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("Copy Worker")
                        }
                    }
                }
            }
        }
    }
}

private fun formatBytes(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> "%.1f KB".format(bytes / 1024.0)
    bytes < 1024L * 1024L * 1024L -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
    else -> "%.2f GB".format(bytes / (1024.0 * 1024.0 * 1024.0))
}
