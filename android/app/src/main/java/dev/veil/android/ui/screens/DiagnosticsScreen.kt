package dev.veil.android.ui.screens

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.veil.android.core.DiagnosticCheck
import dev.veil.android.core.DiagnosticStatus
import dev.veil.android.state.VeilUiState
import dev.veil.android.ui.theme.VeilColors

@Composable
fun DiagnosticsScreen(
    state: VeilUiState,
    onRunSelfTest: () -> Unit,
    onFixAction: (String) -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        SectionCard(title = "6-Point Leak & Privacy Self-Test") {
            Text(
                text = "Verifies (1) Exit IP vs Android OS timezone parity, (2) active DNS resolvers via bash.ws reflector, (3) direct IPv6 egress, (4) active STUN/WebRTC UDP exposure, (5) Android privacy hygiene (Wi-Fi/BLE scanning, Private DNS, Always-On lockdown), and (6) local layer integrity.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(10.dp))
            Button(
                onClick = onRunSelfTest,
                enabled = !state.isRunningDiagnostics,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp)
            ) {
                if (state.isRunningDiagnostics) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Running 6-Point Self-Test...")
                } else {
                    Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Run 6-Point Leak Self-Test")
                }
            }
        }

        val report = state.diagnosticsReport
        if (report != null) {
            val overallColor = VeilColors.forDiagnosticStatus(report.overall)
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                colors = CardDefaults.cardColors(containerColor = overallColor.copy(alpha = 0.14f)),
                border = BorderStroke(1.5.dp, overallColor)
            ) {
                Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Overall: ${report.overall.name}",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = overallColor,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        text = report.ranAtUtc.take(19).replace('T', ' ') + "Z",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            report.checks.forEach { check ->
                DiagnosticCheckCard(check = check, onFixAction = onFixAction)
            }
        } else {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Text(
                    text = "Tap 'Run 6-Point Leak Self-Test' above to probe live DNS resolvers, IPv6 egress, STUN/WebRTC UDP exposure, Android privacy hygiene, timezone parity, and tracker sinkhole resolution.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(14.dp)
                )
            }
        }

        if (state.providerHealth.isNotEmpty()) {
            SectionCard(title = "IP Provider Cascade Health") {
                state.providerHealth.forEachIndexed { idx, ph ->
                    if (idx > 0) HorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "${idx + 1}. ${ph.name}",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            if (ph.lastError.isNotBlank()) {
                                Text(
                                    text = ph.lastError,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = VeilColors.Offline
                                )
                            }
                        }
                        val statusColor = if (ph.inCooldown) VeilColors.Partial else VeilColors.Protected
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = statusColor.copy(alpha = 0.16f)
                        ) {
                            Text(
                                text = if (ph.inCooldown) "Cooldown ${ph.cooldownRemainingSec.toInt()}s" else "Ready",
                                color = statusColor,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DiagnosticCheckCard(
    check: DiagnosticCheck,
    onFixAction: (String) -> Unit
) {
    val color = VeilColors.forDiagnosticStatus(check.status)
    val icon = when (check.status) {
        DiagnosticStatus.PASS -> Icons.Filled.CheckCircle
        DiagnosticStatus.WARN -> Icons.Filled.Warning
        DiagnosticStatus.FAIL -> Icons.Filled.Error
        DiagnosticStatus.INFO -> Icons.Filled.Info
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, color.copy(alpha = 0.55f))
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = check.status.name, tint = color, modifier = Modifier.size(20.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = check.title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f)
                )
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = color.copy(alpha = 0.16f)
                ) {
                    Text(
                        text = check.status.name,
                        color = color,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                    )
                }
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = check.summary,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = check.detail,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (check.fixAction != null) {
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { onFixAction(check.fixAction) },
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Icon(Icons.Filled.Build, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(fixLabel(check.fixAction))
                }
            }
        }
    }
}

private fun fixLabel(action: String): String = when (action) {
    "sync_timezone" -> "Fix: Sync Timezone"
    "refresh_ip" -> "Refresh Exit IP"
    "open_private_dns_settings" -> "Open Private DNS Settings"
    "configure_private_dns" -> "Configure Private DNS (DoT)"
    "block_bg_scanning" -> "Disable Wi-Fi/BLE Scanning"
    "enable_webrtc_block" -> "Harden WebRTC / STUN"
    "enable_ipv6_guard" -> "Harden IPv6"
    "reapply_layers" -> "Re-apply Protection Layers"
    else -> "Fix"
}
