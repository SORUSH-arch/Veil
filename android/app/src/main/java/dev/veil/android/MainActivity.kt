package dev.veil.android

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.HealthAndSafety
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.veil.android.core.UpdateChecker
import dev.veil.android.state.VeilController
import dev.veil.android.ui.screens.AdvancedScreen
import dev.veil.android.ui.screens.DiagnosticsScreen
import dev.veil.android.ui.screens.ShieldScreen
import dev.veil.android.ui.screens.ShieldedBrowserScreen
import dev.veil.android.ui.screens.VpnScreen
import dev.veil.android.ui.theme.VeilTheme
import rikka.shizuku.Shizuku

class MainActivity : ComponentActivity() {

    private val controller: VeilController
        get() = (application as VeilApplication).controller

    private var pendingVpnIsFull: Boolean = false

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            if (pendingVpnIsFull) {
                controller.startBuiltInVpn()
            } else {
                controller.startLocalDnsVpn()
            }
        } else {
            controller.logStore.warn(
                if (pendingVpnIsFull) "VPN" else "DNS-VPN",
                "User declined Android VPN permission"
            )
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted && controller.uiState.value.config.monitorNotificationEnabled) {
            controller.startMonitorForegroundService()
        }
    }

    private val shizukuPermissionListener = Shizuku.OnRequestPermissionResultListener { _, grantResult ->
        if (grantResult == PackageManager.PERMISSION_GRANTED) {
            controller.logStore.info("PRIV", "Shizuku permission granted")
            controller.refreshSystemAndPrivileges(triggerExitRefresh = false)
        } else {
            controller.logStore.warn("PRIV", "Shizuku permission denied")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        runCatching { Shizuku.addRequestPermissionResultListener(shizukuPermissionListener) }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        setContent {
            VeilTheme {
                VeilAppShell(
                    controller = controller,
                    onToggleBuiltInVpn = { connect ->
                        if (connect) {
                            val prepareIntent = controller.prepareLocalDnsVpn()
                            if (prepareIntent != null) {
                                pendingVpnIsFull = true
                                vpnPermissionLauncher.launch(prepareIntent)
                            } else {
                                controller.startBuiltInVpn()
                            }
                        } else {
                            controller.stopBuiltInVpn()
                        }
                    },
                    onToggleLocalDnsVpn = { enable ->
                        if (enable) {
                            val prepareIntent = controller.prepareLocalDnsVpn()
                            if (prepareIntent != null) {
                                pendingVpnIsFull = false
                                vpnPermissionLauncher.launch(prepareIntent)
                            } else {
                                controller.startLocalDnsVpn()
                            }
                        } else {
                            controller.stopLocalDnsVpn()
                        }
                    },
                    onRequestShizuku = {
                        controller.privilegeController.requestShizukuPermission()
                    }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        controller.refreshSystemAndPrivileges(triggerExitRefresh = false)
    }

    override fun onDestroy() {
        runCatching { Shizuku.removeRequestPermissionResultListener(shizukuPermissionListener) }
        super.onDestroy()
    }
}

private data class NavTab(val label: String, val icon: ImageVector)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun VeilAppShell(
    controller: VeilController,
    onToggleBuiltInVpn: (Boolean) -> Unit,
    onToggleLocalDnsVpn: (Boolean) -> Unit,
    onRequestShizuku: () -> Unit
) {
    val state by controller.uiState.collectAsStateWithLifecycle()
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }

    val tabs = listOf(
        NavTab("VPN", Icons.Filled.VpnKey),
        NavTab("Shield", Icons.Filled.Shield),
        NavTab("Checks", Icons.Filled.HealthAndSafety),
        NavTab("Browser", Icons.Filled.Language),
        NavTab("Advanced", Icons.Filled.Tune)
    )

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "Veil v${UpdateChecker.APP_VERSION}",
                        fontWeight = FontWeight.Bold
                    )
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface
                )
            )
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                tabs.forEachIndexed { idx, tab ->
                    NavigationBarItem(
                        selected = selectedTab == idx,
                        onClick = { selectedTab = idx },
                        icon = { Icon(tab.icon, contentDescription = tab.label) },
                        label = { Text(tab.label) }
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            when (selectedTab) {
                0 -> VpnScreen(
                    state = state,
                    onSelectEngine = controller::selectVpnEngine,
                    onToggleConnect = onToggleBuiltInVpn,
                    onSelectLocation = controller::selectVpnLocation,
                    onProbeSpeeds = controller::probeVpnLocations,
                    onSignedIn = controller::onMozillaSignedIn,
                    onImportPairingCode = controller::importPairingCode,
                    onImportToken = controller::importMozillaToken,
                    onSignOut = controller::signOutMozilla,
                    onToggleBlockTrackers = { enabled ->
                        controller.updateConfig { it.copy(vpnBlockTrackers = enabled) }
                    },
                    onToggleWarpHttp2 = { enabled ->
                        controller.updateConfig { it.copy(vpnWarpForceHttp2 = enabled) }
                    },
                    onSaveWarpEndpoint = controller::saveWarpEndpoint,
                    onSaveBridgeUrl = controller::saveVpnBridgeUrl,
                    onTestBridge = controller::testVpnBridge,
                    onDismissError = controller::dismissError,
                    onDismissInfo = controller::dismissInfo
                )
                1 -> ShieldScreen(
                    state = state,
                    onApplyPreset = controller::applyPreset,
                    onRefreshExit = { controller.refreshExit(force = true) },
                    onSyncTimezone = controller::syncTimezoneToExit,
                    onPause15Min = { controller.pauseProtection(15 * 60) },
                    onExtendPause = { controller.extendPause(5 * 60) },
                    onResume = controller::resumeProtection,
                    onToggleAutoSyncTz = { on ->
                        controller.updateConfig { it.copy(autoSyncTz = on) }
                    },
                    onToggleMonitorNotif = { on ->
                        controller.updateConfig { it.copy(monitorNotificationEnabled = on) }
                        if (on) controller.startMonitorForegroundService()
                        else controller.stopMonitorForegroundService()
                    },
                    onToggleLocalDnsVpn = onToggleLocalDnsVpn,
                    onSetPrivateDns = controller::setPrivateDns,
                    onToggleBackgroundScanGuard = controller::setBackgroundScanningGuard,
                    onToggleAlwaysOnLockdown = controller::setAlwaysOnVpnLockdown,
                    onFlushDnsCache = controller::flushDnsCache,
                    onSyncBlocklistPreset = controller::syncBlocklistPreset,
                    onAddBlockedDomain = controller::addCustomBlockedDomain,
                    onAddAllowedDomain = controller::addCustomAllowedDomain,
                    onGetLaunchableApps = controller::getLaunchableApps,
                    onSaveBypassApps = controller::setLocalDnsBypassApps,
                    onToggleRootHosts = controller::setRootHostsBlocker,
                    onToggleRootKillSwitch = controller::setRootKillSwitch,
                    onToggleRootIpv6 = controller::setRootIpv6Guard,
                    onToggleRootWebRtc = controller::setRootWebRtcBlock,
                    onToggleLocationGuard = controller::setLocationGuard,
                    onFixAction = controller::handleFixAction,
                    onDismissError = controller::dismissError,
                    onDismissInfo = controller::dismissInfo
                )
                2 -> DiagnosticsScreen(
                    state = state,
                    onRunSelfTest = controller::runLeakSelfTest,
                    onFixAction = controller::handleFixAction
                )
                3 -> ShieldedBrowserScreen(
                    state = state,
                    isDomainBlocked = { host -> controller.blocklistManager.isBlocked(host) },
                    onLogEvent = { msg -> controller.logStore.info("BROWSER", msg) }
                )
                4 -> AdvancedScreen(
                    state = state,
                    onRequestShizuku = onRequestShizuku,
                    onReprobePrivileges = { controller.refreshSystemAndPrivileges(triggerExitRefresh = false) },
                    onUpdateConfig = controller::updateConfig,
                    onAddBlockedDomain = controller::addCustomBlockedDomain,
                    onAddAllowedDomain = controller::addCustomAllowedDomain,
                    onRemoveCustomDomain = controller::removeCustomDomain,
                    onExportConfigJson = controller::exportConfigJson,
                    onImportConfigJson = controller::importConfigJson,
                    onCheckUpdates = controller::checkForUpdates,
                    onRestoreAllDefaults = controller::restoreAllDefaults,
                    onClearActivityLog = { controller.logStore.clear() }
                )
            }
        }
    }
}
