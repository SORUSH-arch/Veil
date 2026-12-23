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
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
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
    onSelectEngine: (String) -> Unit,
    onToggleConnect: (Boolean) -> Unit,
    onSelectLocation: (String) -> Unit,
    onProbeSpeeds: () -> Unit,
    onSignedIn: (MozillaAccount) -> Unit,
    onImportPairingCode: (String) -> Unit,
    onImportToken: (String) -> Unit,
    onSignOut: () -> Unit,
    onToggleBlockTrackers: (Boolean) -> Unit,
    onToggleWarpHttp2: (Boolean) -> Unit,
    onSaveWarpEndpoint: (String) -> Unit,
    onSaveBridgeUrl: (String) -> Unit,
    onTestBridge: (String) -> Unit,
    onDismissError: () -> Unit,
    onDismissInfo: () -> Unit
) {
    val context = LocalContext.current
    val vpn = state.vpnStatus
    val isWarp = state.config.vpnEngine != "firefox_vpn"

    var showSignInDialog by remember { mutableStateOf(false) }
    var showPairingDialog by remember { mutableStateOf(false) }
    var pairingDraft by remember { mutableStateOf("") }
    var showTokenDialog by remember { mutableStateOf(false) }
    var tokenDraft by remember { mutableStateOf("") }
    var advancedExpanded by remember { mutableStateOf(false) }
    var bridgeDraft by remember(state.config.vpnBridgeUrl) { mutableStateOf(state.config.vpnBridgeUrl) }
    var warpEndpointDraft by remember(state.config.vpnWarpEndpoint) { mutableStateOf(state.config.vpnWarpEndpoint) }

    LaunchedEffect(vpn.error) {
        if (
            vpn.error.contains("406") ||
            vpn.error.contains("451") ||
            vpn.error.contains("Bridge", ignoreCase = true) ||
            vpn.error.contains("HTTP/2", ignoreCase = true)
        ) {
            advancedExpanded = true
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

    if (showPairingDialog) {
        AlertDialog(
            onDismissRequest = { showPairingDialog = false },
            title = { Text("Import from PC (1-Tap)") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "On Veil Desktop → Built-in VPN → Firefox VPN → tap 'Share to Phone', " +
                            "then paste the veil-pair:v1:... code here.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = pairingDraft,
                        onValueChange = { pairingDraft = it },
                        label = { Text("veil-pair:v1:...") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    val code = pairingDraft.trim()
                    showPairingDialog = false
                    pairingDraft = ""
                    if (code.isNotEmpty()) onImportPairingCode(code)
                }) { Text("Import") }
            },
            dismissButton = {
                TextButton(onClick = { showPairingDialog = false }) { Text("Cancel") }
            }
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
        // --- 1. Clean 2-Engine Pill Selector ---
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            EngineModePill(
                title = "Unlimited",
                subtitle = "1-Click • No Login",
                selected = isWarp,
                icon = Icons.Filled.Bolt,
                onClick = { onSelectEngine("warp_unlimited") },
                modifier = Modifier.weight(1f)
            )
            EngineModePill(
                title = "Firefox VPN",
                subtitle = "Pick Country • 50 GB",
                selected = !isWarp,
                icon = Icons.Filled.Public,
                onClick = { onSelectEngine("firefox_vpn") },
                modifier = Modifier.weight(1f)
            )
        }

        // --- 2. Hero Power Card ---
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
                        VpnConnectionState.CONNECTING ->
                            if (isWarp) "Connecting Free Unlimited VPN..." else "Connecting Firefox VPN..."
                        VpnConnectionState.ERROR -> "Connection Failed"
                        VpnConnectionState.DISCONNECTED ->
                            if (isWarp) "Free Unlimited VPN" else "Firefox VPN (Choose Country)"
                    },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = when (vpn.state) {
                        VpnConnectionState.CONNECTED -> {
                            val rtt = vpn.rttMs?.let { " • ${it}ms" }.orEmpty()
                            val tr = vpn.transportLabel.takeIf(String::isNotBlank)?.let { " • $it" }.orEmpty()
                            "Exit IP: ${vpn.exitIp}$rtt$tr • Zero-Leak TUN"
                        }
                        VpnConnectionState.ERROR -> vpn.error.ifBlank { "Unable to reach VPN server" }
                        VpnConnectionState.CONNECTING ->
                            if (isWarp) "Starting Cloudflare WARP MASQUE (auto HTTP/3 → HTTP/2)..."
                            else "Verifying live encrypted tunnel before switching routes..."
                        VpnConnectionState.DISCONNECTED ->
                            if (isWarp) "Tap Connect for instant unlimited bandwidth with zero sign-in."
                            else "Pick an exit country with 50 GB/mo free Mozilla bandwidth."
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
                            when {
                                isConnected -> "Disconnect VPN"
                                isWarp -> "Connect Unlimited VPN"
                                else -> "Connect Firefox VPN"
                            },
                            fontWeight = FontWeight.Bold
                        )
                    }
                }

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

                if (isWarp) {
                    Text(
                        text = "∞ Unlimited Free Bandwidth • Zero Account Needed",
                        style = MaterialTheme.typography.labelSmall,
                        color = VeilColors.Protected,
                        fontWeight = FontWeight.SemiBold
                    )
                } else {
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
        }

        state.errorMessage?.let { err ->
            ErrorBannerCard(message = err, onRetry = { onToggleConnect(true) }, onDismiss = onDismissError)
        }
        state.infoBanner?.let { msg ->
            InfoBannerCard(message = msg, onDismiss = onDismissInfo)
        }

        // --- 3. Contextual Firefox VPN Cards (Hidden in Unlimited 1-Click Mode!) ---
        if (!isWarp) {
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
                        Text("Exit Country", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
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
                            Text(if (vpn.authenticated) "Switch" else "Sign in")
                        }
                        OutlinedButton(onClick = { showPairingDialog = true }) {
                            Icon(Icons.Filled.Devices, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("Import from PC")
                        }
                        if (vpn.authenticated) {
                            TextButton(onClick = onSignOut) { Text("Sign Out") }
                        }
                    }
                }
            }
        }

        // --- 4. Compact Zero-Leak Protection Card ---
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
                            "Filters domains via Veil's ${state.blocklistRuleCount}-rule blocklist + in-tunnel DoH.",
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
                    Text("Android Always-On VPN Kill Switch")
                }
            }
        }

        // --- 5. Single Collapsible Advanced Options Card (Collapsed by Default) ---
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { advancedExpanded = !advancedExpanded },
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.Filled.Tune, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        "Advanced Options",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.weight(1f)
                    )
                    Icon(
                        if (advancedExpanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                        contentDescription = null
                    )
                }

                if (advancedExpanded) {
                    // WARP transport & custom endpoint
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Force TCP / HTTP/2 (WARP)", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Use TCP port 443 immediately if UDP/QUIC is blocked on mobile data.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = state.config.vpnWarpForceHttp2,
                            onCheckedChange = onToggleWarpHttp2
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = warpEndpointDraft,
                            onValueChange = { warpEndpointDraft = it },
                            label = { Text("Custom WARP Endpoint (optional IP[:port])") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedButton(onClick = { onSaveWarpEndpoint(warpEndpointDraft.trim()) }) {
                            Text("Save")
                        }
                    }

                    HorizontalDivider()

                    // Cloudflare Worker Bridge (Firefox VPN on blocked networks)
                    Text(
                        text = "Cloudflare Bridge (Firefox VPN on blocked networks / HTTP 406)",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold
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

                    HorizontalDivider()

                    OutlinedButton(
                        onClick = { showTokenDialog = true },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Paste Raw Mozilla Token (Manual)")
                    }
                }
            }
        }
    }
}

@Composable
private fun EngineModePill(
    title: String,
    subtitle: String,
    selected: Boolean,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        onClick = onClick,
        modifier = modifier,
        shape = RoundedCornerShape(14.dp),
        color = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant,
        border = BorderStroke(
            width = if (selected) 2.dp else 1.dp,
            color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant
        )
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 9.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp),
                    tint = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(modifier = Modifier.width(5.dp))
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                    color = if (selected) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurface
                )
            }
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelSmall,
                color = if (selected) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

private fun formatBytes(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> "%.1f KB".format(bytes / 1024.0)
    bytes < 1024L * 1024L * 1024L -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
    else -> "%.2f GB".format(bytes / (1024.0 * 1024.0 * 1024.0))
}
