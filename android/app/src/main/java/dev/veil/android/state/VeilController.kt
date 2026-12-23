package dev.veil.android.state

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import dev.veil.android.core.ActivityLogEntry
import dev.veil.android.core.ActivityLogStore
import dev.veil.android.core.AndroidCapabilities
import dev.veil.android.core.BlocklistManager
import dev.veil.android.core.ConfigStore
import dev.veil.android.core.DiagnosticStatus
import dev.veil.android.core.DiagnosticsReport
import dev.veil.android.core.DnsQueryLogEntry
import dev.veil.android.core.EnforcementStatus
import dev.veil.android.core.ExitInfo
import dev.veil.android.core.ExitIpDetector
import dev.veil.android.core.LayerHealthState
import dev.veil.android.core.LayerPill
import dev.veil.android.core.LeakDiagnostics
import dev.veil.android.core.PresetMode
import dev.veil.android.core.PrivacyHygieneSnapshot
import dev.veil.android.core.PrivilegeTier
import dev.veil.android.core.ProviderHealth
import dev.veil.android.core.ShieldState
import dev.veil.android.core.UpdateCheckResult
import dev.veil.android.core.UpdateChecker
import dev.veil.android.core.VeilConfig
import dev.veil.android.platform.AndroidEnforcer
import dev.veil.android.platform.AndroidSettingsNavigator
import dev.veil.android.platform.NetworkEventMonitor
import dev.veil.android.platform.NetworkSnapshot
import dev.veil.android.platform.PrivilegeController
import dev.veil.android.platform.StateSnapshotStore
import dev.veil.android.service.VeilDnsVpnService
import dev.veil.android.service.VeilMonitorService
import dev.veil.android.service.VeilQuickSettingsTile
import dev.veil.android.vpn.BridgeWebSocketTunnel
import dev.veil.android.vpn.GuardianClient
import dev.veil.android.vpn.MozillaAccount
import dev.veil.android.vpn.VeilVpnEngine
import dev.veil.android.vpn.VpnConnectionState
import dev.veil.android.vpn.VpnLocation
import dev.veil.android.vpn.VpnRuntimeStatus
import dev.veil.android.widget.VeilShieldWidgetProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.TimeZone

data class VeilUiState(
    val config: VeilConfig = VeilConfig(),
    val capabilities: AndroidCapabilities = AndroidCapabilities.forTier(PrivilegeTier.STANDARD),
    val shieldState: ShieldState = ShieldState.UNPROTECTED,
    val shieldTitle: String = "Initializing...",
    val shieldSubtitle: String = "Probing network and privacy layers...",
    val exitInfo: ExitInfo? = null,
    val activeOsTz: String = TimeZone.getDefault().id,
    val timezoneMatches: Boolean = false,
    val isRefreshingExit: Boolean = false,
    val isRunningDiagnostics: Boolean = false,
    val isSyncingBlocklist: Boolean = false,
    val isBusyAction: Boolean = false,
    val errorMessage: String? = null,
    val infoBanner: String? = null,
    val healthPills: List<LayerPill> = emptyList(),
    val diagnosticsReport: DiagnosticsReport? = null,
    val providerHealth: List<ProviderHealth> = emptyList(),
    val activityLog: List<ActivityLogEntry> = emptyList(),
    val recentDnsQueries: List<DnsQueryLogEntry> = emptyList(),
    val blocklistRuleCount: Int = 62,
    val privacyHygiene: PrivacyHygieneSnapshot? = null,
    val detectedVpnAppPkg: String? = null,
    val detectedVpnAppUid: Int? = null,
    val networkTransport: String = "Checking...",
    val activeVpnInterface: String? = null,
    val thirdPartyVpnActive: Boolean = false,
    val localDnsVpnActive: Boolean = false,
    val builtInVpnActive: Boolean = false,
    val vpnStatus: VpnRuntimeStatus = VpnRuntimeStatus(),
    val vpnLocations: List<VpnLocation> = GuardianClient.FALLBACK_LOCATIONS,
    val localDnsBlockedCount: Long = 0L,
    val localDnsLastBlocked: String = "",
    val rootHostsActive: Boolean = false,
    val rootKillSwitchActive: Boolean = false,
    val rootIpv6GuardActive: Boolean = false,
    val rootWebRtcBlocked: Boolean = false,
    val osLocationEnabled: Boolean? = null,
    val autoTimeZoneEnabled: Boolean? = null,
    val pausedRemainingSec: Int = 0,
    val updateResult: UpdateCheckResult? = null,
    val isCheckingUpdate: Boolean = false,
    val shizukuInstalledOrRunning: Boolean = false,
    val shizukuPermissionGranted: Boolean = false
)

/**
 * Application-scoped reactive state controller shared by MainActivity, VeilMonitorService,
 * VeilDnsVpnService, VeilQuickSettingsTile, and VeilShieldWidgetProvider.
 */
class VeilController(private val appContext: Context) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private val configStore = ConfigStore(File(appContext.filesDir, "veil_config.json"))
    private val snapshotStore = StateSnapshotStore(File(appContext.filesDir, "veil_state_snapshot.json"))
    val privilegeController = PrivilegeController()
    val blocklistManager = BlocklistManager(appContext.filesDir)
    private val enforcer = AndroidEnforcer(appContext, privilegeController, snapshotStore)
    val logStore = ActivityLogStore()
    private val detector = ExitIpDetector()
    val vpnEngine = VeilVpnEngine(
        context = appContext,
        blocklistManager = blocklistManager,
        onDnsQueryLogged = { domain, blocked, upstream ->
            VeilDnsVpnService.recordExternalQuery(domain, blocked, upstream)
        }
    )

    private val _uiState = MutableStateFlow(VeilUiState())
    val uiState: StateFlow<VeilUiState> = _uiState.asStateFlow()

    private var networkMonitor: NetworkEventMonitor? = null
    private var debounceRefreshJob: Job? = null
    private var pauseTimerJob: Job? = null
    private var vpnStatsJob: Job? = null
    private var pausedLayersSnapshot: PausedLayers? = null
    private var monitoringStarted = false

    // Alert transition tracking (avoid false alerts on initial cold launch)
    private var initializedExitSeen = false
    private var prevThirdPartyVpnActive = false

    private data class PausedLayers(
        val hadKillSwitch: Boolean,
        val hadIpv6Guard: Boolean,
        val hadWebRtcBlock: Boolean,
        val hadLocalDnsVpn: Boolean
    )

    init {
        val loadedConfig = runCatching { configStore.load() }.getOrDefault(VeilConfig())
        detector.updateProviderOrder(loadedConfig.providerOrder)
        blocklistManager.updateCustomRules(
            loadedConfig.customBlockedDomains,
            loadedConfig.customAllowedDomains
        )
        _uiState.update {
            it.copy(
                config = loadedConfig,
                blocklistRuleCount = blocklistManager.ruleCount()
            )
        }

        scope.launch {
            logStore.entries.collectLatest { entries ->
                _uiState.update { it.copy(activityLog = entries) }
            }
        }
        scope.launch {
            VeilDnsVpnService.isRunning.collectLatest { running ->
                _uiState.update { it.copy(localDnsVpnActive = running) }
                recomputeDerivedState()
            }
        }
        scope.launch {
            VeilDnsVpnService.isFullVpnRunning.collectLatest { running ->
                _uiState.update { it.copy(builtInVpnActive = running) }
                if (!running && vpnEngine.status.value.state == VpnConnectionState.CONNECTED) {
                    vpnEngine.stopProxy()
                }
                recomputeDerivedState()
            }
        }
        scope.launch {
            vpnEngine.status.collectLatest { st ->
                _uiState.update { it.copy(vpnStatus = st) }
                recomputeDerivedState()
            }
        }
        scope.launch {
            vpnEngine.locations.collectLatest { locs ->
                _uiState.update { it.copy(vpnLocations = locs) }
            }
        }
        scope.launch {
            VeilDnsVpnService.blockedCount.collectLatest { count ->
                _uiState.update { it.copy(localDnsBlockedCount = count) }
            }
        }
        scope.launch {
            VeilDnsVpnService.lastBlockedDomain.collectLatest { dom ->
                _uiState.update { it.copy(localDnsLastBlocked = dom) }
            }
        }
        scope.launch {
            VeilDnsVpnService.recentQueries.collectLatest { queries ->
                _uiState.update { it.copy(recentDnsQueries = queries) }
            }
        }

        ensureMonitoringStarted()
        refreshSystemAndPrivileges(triggerExitRefresh = true)
    }

    fun ensureMonitoringStarted() {
        if (monitoringStarted) return
        monitoringStarted = true
        networkMonitor = NetworkEventMonitor(
            context = appContext,
            isVeilOwnVpnRunning = { VeilDnsVpnService.isRunning.value },
            isVeilFullVpnRunning = { VeilDnsVpnService.isFullVpnRunning.value },
            onNetworkChanged = { reason, snap ->
                scope.launch {
                    val wasVpn = prevThirdPartyVpnActive
                    applyNetworkSnapshot(snap)
                    logStore.info("NET", "Network change ($reason): ${snap.transportLabel}")

                    // High-priority alert if third-party VPN drops unexpectedly while not paused
                    val cur = _uiState.value
                    if (initializedExitSeen && wasVpn && !snap.thirdPartyVpnActive &&
                        cur.pausedRemainingSec == 0 && cur.config.alertNotificationsEnabled
                    ) {
                        VeilMonitorService.postPrivacyAlert(
                            appContext,
                            VeilMonitorService.ALERT_ID_VPN_DROP,
                            "Veil Alert: VPN Disconnected",
                            "Your VPN tunnel dropped (${snap.transportLabel}). Verify traffic or enable Always-On VPN lockdown."
                        )
                        logStore.warn("ALERT", "VPN tunnel dropped unexpectedly")
                    }
                    prevThirdPartyVpnActive = snap.thirdPartyVpnActive

                    // Flush DNS cache on Root if network transport changed
                    if (cur.capabilities.canFlushDns && reason in setOf("network_available", "link_changed")) {
                        enforcer.flushDnsCache(cur.capabilities.privilegeTier)
                    }

                    debounceRefreshJob?.cancel()
                    debounceRefreshJob = scope.launch {
                        delay(1_200L)
                        refreshExit(force = true)
                    }
                }
            }
        ).also { it.start() }

        if (_uiState.value.config.monitorNotificationEnabled) {
            startMonitorForegroundService()
        }
    }

    fun startMonitorForegroundService() {
        val intent = Intent(appContext, VeilMonitorService::class.java).apply {
            action = VeilMonitorService.ACTION_START
        }
        runCatching { ContextCompat.startForegroundService(appContext, intent) }
    }

    fun stopMonitorForegroundService() {
        val intent = Intent(appContext, VeilMonitorService::class.java).apply {
            action = VeilMonitorService.ACTION_STOP
        }
        runCatching { appContext.startService(intent) }
    }

    fun refreshSystemAndPrivileges(triggerExitRefresh: Boolean = false) {
        scope.launch {
            val shizukuRunning = privilegeController.isShizukuAvailable()
            val shizukuGranted = privilegeController.isShizukuPermissionGranted()
            if (shizukuGranted) {
                privilegeController.bindShizukuServiceIfReady()
            }
            val tier = privilegeController.detectPrivilegeTier()
            val netSnap = networkMonitor?.snapshot()
            val rootHosts = enforcer.isRootHostsActive(tier)
            val hygiene = enforcer.readPrivacyHygiene(tier)
            val (vpnPkg, vpnUid) = enforcer.detectActiveVpnUid(tier, _uiState.value.config.vpnAppUidOverride)
            val snap = snapshotStore.load()

            prevThirdPartyVpnActive = netSnap?.thirdPartyVpnActive ?: prevThirdPartyVpnActive

            _uiState.update { cur ->
                val caps = AndroidCapabilities.forTier(
                    tier = tier,
                    thirdPartyVpnActive = netSnap?.thirdPartyVpnActive ?: cur.thirdPartyVpnActive,
                    privateDnsMode = hygiene.privateDnsMode,
                    privateDnsSpecifier = hygiene.privateDnsSpecifier
                )
                cur.copy(
                    capabilities = caps,
                    privacyHygiene = hygiene,
                    detectedVpnAppPkg = vpnPkg,
                    detectedVpnAppUid = vpnUid,
                    activeOsTz = enforcer.getActiveOsTimezone(),
                    autoTimeZoneEnabled = enforcer.isAutoTimeZoneEnabled(),
                    osLocationEnabled = enforcer.isLocationEnabled(),
                    rootHostsActive = rootHosts,
                    rootKillSwitchActive = snap.killSwitchApplied && tier == PrivilegeTier.ROOT,
                    rootIpv6GuardActive = snap.ipv6GuardApplied && tier == PrivilegeTier.ROOT,
                    rootWebRtcBlocked = snap.webrtcBlockApplied && tier == PrivilegeTier.ROOT,
                    networkTransport = netSnap?.transportLabel ?: cur.networkTransport,
                    activeVpnInterface = netSnap?.vpnInterfaceName,
                    thirdPartyVpnActive = netSnap?.thirdPartyVpnActive ?: cur.thirdPartyVpnActive,
                    shizukuInstalledOrRunning = shizukuRunning,
                    shizukuPermissionGranted = shizukuGranted
                )
            }
            logStore.info("PRIV", "Privilege tier: ${tier.label}" + (vpnUid?.let { " | VPN UID: $it" } ?: ""))
            recomputeDerivedState()
            if (triggerExitRefresh) {
                refreshExit(force = true)
            }
        }
    }

    private fun applyNetworkSnapshot(snap: NetworkSnapshot) {
        _uiState.update { cur ->
            val caps = AndroidCapabilities.forTier(
                tier = cur.capabilities.privilegeTier,
                thirdPartyVpnActive = snap.thirdPartyVpnActive,
                privateDnsMode = snap.privateDnsMode,
                privateDnsSpecifier = snap.privateDnsSpecifier
            )
            cur.copy(
                capabilities = caps,
                networkTransport = snap.transportLabel,
                activeVpnInterface = snap.vpnInterfaceName,
                thirdPartyVpnActive = snap.thirdPartyVpnActive,
                activeOsTz = enforcer.getActiveOsTimezone()
            )
        }
        recomputeDerivedState()
    }

    fun refreshExit(force: Boolean = false) {
        if (_uiState.value.isRefreshingExit) return
        scope.launch {
            _uiState.update { it.copy(isRefreshingExit = true) }
            val cfg = _uiState.value.config
            val vpnSt = _uiState.value.vpnStatus
            val proxy = when {
                vpnSt.state == VpnConnectionState.CONNECTED && vpnSt.proxyPort in 1..65535 ->
                    "http://127.0.0.1:${vpnSt.proxyPort}"
                cfg.useLookupProxy -> cfg.proxyUrl.takeIf(String::isNotBlank)
                else -> null
            }
            val netSnap = networkMonitor?.snapshot()
            if (netSnap != null) applyNetworkSnapshot(netSnap)
            val netKey = netSnap?.networkKey ?: "default"

            val result = withContext(Dispatchers.IO) {
                runCatching { detector.detect(proxyUrl = proxy, networkKey = netKey, force = force) }
            }

            result.onSuccess { info ->
                val prevInfo = _uiState.value.exitInfo
                _uiState.update {
                    it.copy(
                        exitInfo = info,
                        activeOsTz = enforcer.getActiveOsTimezone(),
                        isRefreshingExit = false,
                        errorMessage = null,
                        providerHealth = detector.providerHealth()
                    )
                }
                if (prevInfo?.ip != info.ip) {
                    logStore.info("IP", "Exit IP ${info.ip} (${info.countryCode}, ${info.ianaTz}) via ${info.provider}")
                }
                recomputeDerivedState()

                val cur = _uiState.value
                // Fire transition alerts after initial exit has been observed
                if (initializedExitSeen && prevInfo != null && cur.pausedRemainingSec == 0 && cur.config.alertNotificationsEnabled) {
                    if (prevInfo.countryCode.isNotBlank() && info.countryCode.isNotBlank() &&
                        prevInfo.countryCode != info.countryCode
                    ) {
                        VeilMonitorService.postPrivacyAlert(
                            appContext,
                            VeilMonitorService.ALERT_ID_COUNTRY_CHANGE,
                            "Veil Alert: Exit Country Changed (${prevInfo.countryCode} → ${info.countryCode})",
                            "New exit IP ${info.ip} (${info.city.ifBlank { info.countryName }}). Timezone: ${info.ianaTz}."
                        )
                    }
                    if (!cur.timezoneMatches && (!cur.config.autoSyncTz || !cur.capabilities.canAutoSyncTimezone) &&
                        prevInfo.ianaTz != info.ianaTz
                    ) {
                        VeilMonitorService.postPrivacyAlert(
                            appContext,
                            VeilMonitorService.ALERT_ID_TZ_DRIFT,
                            "Veil Alert: Timezone Mismatch",
                            "Android TZ is ${cur.activeOsTz}, but exit IP is ${info.ianaTz} (${info.utcOffset})."
                        )
                    }
                }
                initializedExitSeen = true

                if (cur.config.autoSyncTz && !cur.timezoneMatches && cur.capabilities.canAutoSyncTimezone) {
                    syncTimezoneToExit()
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isRefreshingExit = false,
                        errorMessage = err.message ?: "Exit IP lookup failed",
                        providerHealth = detector.providerHealth()
                    )
                }
                logStore.error("IP", err.message ?: "Exit IP lookup failed")
                recomputeDerivedState()
            }
        }
    }

    fun syncTimezoneToExit() {
        val info = _uiState.value.exitInfo
        if (info == null) {
            _uiState.update { it.copy(errorMessage = "Detect exit IP first before syncing timezone.") }
            return
        }
        val tier = _uiState.value.capabilities.privilegeTier
        if (tier == PrivilegeTier.STANDARD) {
            logStore.info("TZ", "Opening Date & Time settings to match ${info.ianaTz}")
            AndroidSettingsNavigator.openDateTimeSettings(appContext)
            _uiState.update {
                it.copy(infoBanner = "Target VPN timezone: ${info.ianaTz} (${info.utcOffset}). Connect Shizuku or Root for automatic 1-tap sync.")
            }
            return
        }

        scope.launch {
            _uiState.update { it.copy(isBusyAction = true) }
            val res = enforcer.syncTimezone(info.ianaTz, tier)
            res.onSuccess { msg ->
                logStore.info("TZ", msg)
                _uiState.update {
                    it.copy(
                        isBusyAction = false,
                        activeOsTz = enforcer.getActiveOsTimezone(),
                        autoTimeZoneEnabled = enforcer.isAutoTimeZoneEnabled(),
                        errorMessage = null,
                        infoBanner = msg
                    )
                }
            }.onFailure { err ->
                logStore.error("TZ", err.message ?: "TZ sync failed")
                _uiState.update { it.copy(isBusyAction = false, errorMessage = err.message) }
            }
            recomputeDerivedState()
        }
    }

    fun setPrivateDns(mode: String, hostname: String? = null) {
        val tier = _uiState.value.capabilities.privilegeTier
        if (tier == PrivilegeTier.STANDARD) {
            AndroidSettingsNavigator.openPrivateDnsSettings(appContext)
            _uiState.update {
                it.copy(infoBanner = "Set Private DNS hostname to ${hostname ?: _uiState.value.config.preferredPrivateDnsHost} in Network Settings (automatic with Shizuku/Root).")
            }
            return
        }
        scope.launch {
            _uiState.update { it.copy(isBusyAction = true) }
            val res = enforcer.setPrivateDns(mode, hostname, tier)
            res.onSuccess { msg ->
                logStore.info("PDNS", msg)
                if (mode == "hostname" && !hostname.isNullOrBlank()) {
                    saveConfig(_uiState.value.config.copy(preferredPrivateDnsHost = hostname))
                }
                val hygiene = enforcer.readPrivacyHygiene(tier)
                _uiState.update { cur ->
                    cur.copy(
                        isBusyAction = false,
                        privacyHygiene = hygiene,
                        capabilities = AndroidCapabilities.forTier(
                            tier = tier,
                            thirdPartyVpnActive = cur.thirdPartyVpnActive,
                            privateDnsMode = hygiene.privateDnsMode,
                            privateDnsSpecifier = hygiene.privateDnsSpecifier
                        ),
                        errorMessage = null,
                        infoBanner = msg
                    )
                }
            }.onFailure { err ->
                logStore.error("PDNS", err.message ?: "Private DNS update failed")
                _uiState.update { it.copy(isBusyAction = false, errorMessage = err.message) }
            }
            recomputeDerivedState()
        }
    }

    fun setBackgroundScanningGuard(block: Boolean) {
        val tier = _uiState.value.capabilities.privilegeTier
        if (tier == PrivilegeTier.STANDARD) {
            AndroidSettingsNavigator.openLocationSettings(appContext)
            _uiState.update {
                it.copy(infoBanner = "Disable Wi-Fi & Bluetooth scanning in Location Services (automatic with Shizuku/Root).")
            }
            return
        }
        scope.launch {
            _uiState.update { it.copy(isBusyAction = true) }
            val res = enforcer.setBackgroundScanningGuard(block, tier)
            res.onSuccess { msg ->
                logStore.info("SCAN", msg)
                saveConfig(_uiState.value.config.copy(enableBackgroundScanGuard = block))
                val hygiene = enforcer.readPrivacyHygiene(tier)
                _uiState.update {
                    it.copy(isBusyAction = false, privacyHygiene = hygiene, errorMessage = null, infoBanner = msg)
                }
            }.onFailure { err ->
                logStore.error("SCAN", err.message ?: "Background scan guard failed")
                _uiState.update { it.copy(isBusyAction = false, errorMessage = err.message) }
            }
            recomputeDerivedState()
        }
    }

    fun setAlwaysOnVpnLockdown(enabled: Boolean) {
        val tier = _uiState.value.capabilities.privilegeTier
        if (tier == PrivilegeTier.STANDARD) {
            AndroidSettingsNavigator.openVpnSettings(appContext)
            return
        }
        scope.launch {
            _uiState.update { it.copy(isBusyAction = true) }
            val res = enforcer.setAlwaysOnVpnLockdown(enabled, tier)
            res.onSuccess { msg ->
                logStore.info("VPN", msg)
                val hygiene = enforcer.readPrivacyHygiene(tier)
                _uiState.update {
                    it.copy(isBusyAction = false, privacyHygiene = hygiene, errorMessage = null, infoBanner = msg)
                }
            }.onFailure { err ->
                logStore.error("VPN", err.message ?: "Lockdown toggle failed")
                _uiState.update { it.copy(isBusyAction = false, errorMessage = err.message) }
            }
            recomputeDerivedState()
        }
    }

    fun flushDnsCache() {
        val tier = _uiState.value.capabilities.privilegeTier
        scope.launch {
            _uiState.update { it.copy(isBusyAction = true) }
            val res = enforcer.flushDnsCache(tier)
            res.onSuccess { msg ->
                logStore.info("DNS", msg)
                _uiState.update { it.copy(isBusyAction = false, errorMessage = null, infoBanner = msg) }
            }.onFailure { err ->
                logStore.error("DNS", err.message ?: "DNS flush failed")
                _uiState.update { it.copy(isBusyAction = false, errorMessage = err.message) }
            }
        }
    }

    fun syncBlocklistPreset(presetId: String) {
        if (_uiState.value.isSyncingBlocklist) return
        scope.launch {
            _uiState.update { it.copy(isSyncingBlocklist = true) }
            val res = withContext(Dispatchers.IO) {
                runCatching { blocklistManager.downloadAndInstallPreset(presetId) }
            }
            res.onSuccess { count ->
                saveConfig(_uiState.value.config.copy(activeBlocklistPreset = presetId))
                _uiState.update {
                    it.copy(
                        isSyncingBlocklist = false,
                        blocklistRuleCount = count,
                        errorMessage = null,
                        infoBanner = "Blocklist '$presetId' active ($count domains)."
                    )
                }
                logStore.info("LIST", "Loaded blocklist preset '$presetId' ($count rules)")
            }.onFailure { err ->
                _uiState.update {
                    it.copy(isSyncingBlocklist = false, errorMessage = "Blocklist sync failed: ${err.message}")
                }
                logStore.error("LIST", err.message ?: "Blocklist sync failed")
            }
        }
    }

    fun addCustomBlockedDomain(rawDomain: String) {
        val clean = VeilConfig.sanitizeDomain(rawDomain) ?: run {
            _uiState.update { it.copy(errorMessage = "Invalid domain: '$rawDomain'") }
            return
        }
        val cur = _uiState.value.config
        val nextBlocked = (cur.customBlockedDomains + clean).distinct()
        val nextAllowed = cur.customAllowedDomains.filterNot { it == clean }
        updateConfig { it.copy(customBlockedDomains = nextBlocked, customAllowedDomains = nextAllowed) }
        logStore.info("LIST", "Added '$clean' to custom blocklist")
    }

    fun addCustomAllowedDomain(rawDomain: String) {
        val clean = VeilConfig.sanitizeDomain(rawDomain) ?: run {
            _uiState.update { it.copy(errorMessage = "Invalid domain: '$rawDomain'") }
            return
        }
        val cur = _uiState.value.config
        val nextAllowed = (cur.customAllowedDomains + clean).distinct()
        val nextBlocked = cur.customBlockedDomains.filterNot { it == clean }
        updateConfig { it.copy(customBlockedDomains = nextBlocked, customAllowedDomains = nextAllowed) }
        logStore.info("LIST", "Added '$clean' to custom whitelist")
    }

    fun removeCustomDomain(domain: String) {
        updateConfig {
            it.copy(
                customBlockedDomains = it.customBlockedDomains.filterNot { d -> d == domain },
                customAllowedDomains = it.customAllowedDomains.filterNot { d -> d == domain }
            )
        }
    }

    fun setLocalDnsBypassApps(packages: List<String>) {
        updateConfig { it.copy(localDnsBypassApps = packages.distinct()) }
        if (_uiState.value.localDnsVpnActive && prepareLocalDnsVpn() == null) {
            startLocalDnsVpn()
        }
    }

    fun getLaunchableApps(): List<Pair<String, String>> {
        val pm = appContext.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = runCatching { pm.queryIntentActivities(intent, 0) }.getOrDefault(emptyList())
        return resolved
            .mapNotNull { ri ->
                val pkg = ri.activityInfo?.packageName ?: return@mapNotNull null
                if (pkg == appContext.packageName) return@mapNotNull null
                val label = runCatching { ri.loadLabel(pm).toString() }.getOrDefault(pkg)
                label to pkg
            }
            .distinctBy { it.second }
            .sortedBy { it.first.lowercase() }
    }

    fun runLeakSelfTest() {
        if (_uiState.value.isRunningDiagnostics) return
        scope.launch {
            _uiState.update { it.copy(isRunningDiagnostics = true) }
            val tier = _uiState.value.capabilities.privilegeTier
            val freshHygiene = enforcer.readPrivacyHygiene(tier)
            _uiState.update { it.copy(privacyHygiene = freshHygiene) }
            val cur = _uiState.value
            val status = buildEnforcementStatus(cur)
            logStore.info("DIAG", "Running 6-point Leak Self-Test (TZ, DNS, IPv6, STUN, Hygiene, Integrity)...")
            val report = withContext(Dispatchers.IO) {
                LeakDiagnostics.runLeakSelfTest(
                    exitInfo = cur.exitInfo,
                    status = status,
                    proxyMode = cur.config.useLookupProxy && cur.config.proxyUrl.isNotBlank()
                )
            }
            _uiState.update {
                it.copy(
                    diagnosticsReport = report,
                    isRunningDiagnostics = false
                )
            }
            logStore.info("DIAG", "Self-test complete: overall=${report.overall.name}")
            recomputeDerivedState()
        }
    }

    fun applyPreset(mode: PresetMode) {
        val tier = _uiState.value.capabilities.privilegeTier
        val updated = _uiState.value.config.applyPreset(mode, tier)
        saveConfig(updated)
        logStore.info("PRESET", "Applied ${mode.label} preset for ${tier.label}")

        scope.launch {
            if (tier == PrivilegeTier.ROOT) {
                setRootHostsBlocker(updated.enableRootHostsBlocker)
                setRootIpv6Guard(updated.enableRootIpv6Guard)
                setRootWebRtcBlock(updated.enableRootWebRtcUdpBlock)
                if (updated.enableRootKillSwitch && _uiState.value.activeVpnInterface != null) {
                    setRootKillSwitch(true)
                } else if (!updated.enableRootKillSwitch) {
                    setRootKillSwitch(false)
                }
            }
            if (tier != PrivilegeTier.STANDARD) {
                setLocationGuard(updated.enableLocationGuard)
                setBackgroundScanningGuard(updated.enableBackgroundScanGuard)
                if (updated.autoSyncTz && _uiState.value.exitInfo != null && !_uiState.value.timezoneMatches) {
                    syncTimezoneToExit()
                }
            }
        }
    }

    fun updateConfig(transform: (VeilConfig) -> VeilConfig) {
        runCatching {
            val next = transform(_uiState.value.config).validated()
            saveConfig(next)
            detector.updateProviderOrder(next.providerOrder)
            blocklistManager.updateCustomRules(next.customBlockedDomains, next.customAllowedDomains)
            _uiState.update { it.copy(blocklistRuleCount = blocklistManager.ruleCount()) }
        }.onFailure { err ->
            _uiState.update { it.copy(errorMessage = err.message ?: "Invalid configuration value") }
        }
    }

    private fun saveConfig(config: VeilConfig) {
        runCatching { configStore.save(config) }
        _uiState.update { it.copy(config = config) }
        recomputeDerivedState()
    }

    fun exportConfigJson(): String = configStore.exportJson(_uiState.value.config)

    fun importConfigJson(rawJson: String): Result<Unit> = runCatching {
        val parsed = configStore.importJson(rawJson)
        detector.updateProviderOrder(parsed.providerOrder)
        blocklistManager.updateCustomRules(parsed.customBlockedDomains, parsed.customAllowedDomains)
        _uiState.update {
            it.copy(
                config = parsed,
                blocklistRuleCount = blocklistManager.ruleCount(),
                infoBanner = "Imported Veil configuration."
            )
        }
        logStore.info("CONFIG", "Imported Veil configuration JSON")
        recomputeDerivedState()
    }

    fun setRootHostsBlocker(enabled: Boolean) {
        val tier = _uiState.value.capabilities.privilegeTier
        scope.launch {
            _uiState.update { it.copy(isBusyAction = true) }
            val res = enforcer.setRootHostsBlocker(enabled, tier)
            res.onSuccess { msg ->
                logStore.info("HOSTS", msg)
                saveConfig(_uiState.value.config.copy(enableRootHostsBlocker = enabled, preset = PresetMode.CUSTOM.id))
                _uiState.update { it.copy(isBusyAction = false, rootHostsActive = enabled, errorMessage = null, infoBanner = msg) }
            }.onFailure { err ->
                logStore.error("HOSTS", err.message ?: "Hosts update failed")
                _uiState.update { it.copy(isBusyAction = false, errorMessage = err.message) }
            }
            recomputeDerivedState()
        }
    }

    fun setRootKillSwitch(enabled: Boolean) {
        val cur = _uiState.value
        scope.launch {
            _uiState.update { it.copy(isBusyAction = true) }
            val res = enforcer.setRootKillSwitch(
                enabled = enabled,
                vpnInterface = cur.activeVpnInterface,
                lanExclusion = cur.config.lanExclusion,
                customLanCidrs = cur.config.customLanCidrs,
                tier = cur.capabilities.privilegeTier,
                vpnAppUidOverride = cur.config.vpnAppUidOverride
            )
            res.onSuccess { msg ->
                logStore.info("FW", msg)
                saveConfig(cur.config.copy(enableRootKillSwitch = enabled, preset = PresetMode.CUSTOM.id))
                _uiState.update { it.copy(isBusyAction = false, rootKillSwitchActive = enabled, errorMessage = null, infoBanner = msg) }
            }.onFailure { err ->
                logStore.error("FW", err.message ?: "Kill switch failed")
                _uiState.update { it.copy(isBusyAction = false, errorMessage = err.message) }
            }
            recomputeDerivedState()
        }
    }

    fun setRootIpv6Guard(enabled: Boolean) {
        val cur = _uiState.value
        scope.launch {
            _uiState.update { it.copy(isBusyAction = true) }
            val res = enforcer.setRootIpv6Guard(enabled, cur.activeVpnInterface, cur.capabilities.privilegeTier)
            res.onSuccess { msg ->
                logStore.info("IPv6", msg)
                saveConfig(cur.config.copy(enableRootIpv6Guard = enabled, preset = PresetMode.CUSTOM.id))
                _uiState.update { it.copy(isBusyAction = false, rootIpv6GuardActive = enabled, errorMessage = null, infoBanner = msg) }
            }.onFailure { err ->
                logStore.error("IPv6", err.message ?: "IPv6 guard failed")
                _uiState.update { it.copy(isBusyAction = false, errorMessage = err.message) }
            }
            recomputeDerivedState()
        }
    }

    fun setRootWebRtcBlock(enabled: Boolean) {
        val cur = _uiState.value
        scope.launch {
            _uiState.update { it.copy(isBusyAction = true) }
            val res = enforcer.setRootWebRtcBlock(enabled, cur.capabilities.privilegeTier)
            res.onSuccess { msg ->
                logStore.info("WEBRTC", msg)
                saveConfig(cur.config.copy(enableRootWebRtcUdpBlock = enabled, preset = PresetMode.CUSTOM.id))
                _uiState.update { it.copy(isBusyAction = false, rootWebRtcBlocked = enabled, errorMessage = null, infoBanner = msg) }
            }.onFailure { err ->
                logStore.error("WEBRTC", err.message ?: "WebRTC block failed")
                _uiState.update { it.copy(isBusyAction = false, errorMessage = err.message) }
            }
            recomputeDerivedState()
        }
    }

    fun setLocationGuard(block: Boolean) {
        val tier = _uiState.value.capabilities.privilegeTier
        if (tier == PrivilegeTier.STANDARD) {
            AndroidSettingsNavigator.openLocationSettings(appContext)
            return
        }
        scope.launch {
            _uiState.update { it.copy(isBusyAction = true) }
            val res = enforcer.setLocationGuard(block, tier)
            res.onSuccess { msg ->
                logStore.info("LOC", msg)
                saveConfig(_uiState.value.config.copy(enableLocationGuard = block, preset = PresetMode.CUSTOM.id))
                _uiState.update {
                    it.copy(
                        isBusyAction = false,
                        osLocationEnabled = enforcer.isLocationEnabled(),
                        errorMessage = null,
                        infoBanner = msg
                    )
                }
            }.onFailure { err ->
                logStore.error("LOC", err.message ?: "Location toggle failed")
                _uiState.update { it.copy(isBusyAction = false, errorMessage = err.message) }
            }
            recomputeDerivedState()
        }
    }

    fun prepareLocalDnsVpn(): Intent? = VpnService.prepare(appContext)

    fun startLocalDnsVpn() {
        val cfg = _uiState.value.config
        val intent = Intent(appContext, VeilDnsVpnService::class.java).apply {
            action = VeilDnsVpnService.ACTION_START
            putExtra(VeilDnsVpnService.EXTRA_UPSTREAM_DNS, cfg.upstreamDnsServer)
            putExtra(VeilDnsVpnService.EXTRA_USE_DOH, cfg.localDnsUseDoh)
            putExtra(VeilDnsVpnService.EXTRA_DOH_URL, cfg.localDnsDohUrl)
            putStringArrayListExtra(VeilDnsVpnService.EXTRA_BYPASS_APPS, ArrayList(cfg.localDnsBypassApps))
        }
        ContextCompat.startForegroundService(appContext, intent)
        saveConfig(cfg.copy(enableLocalDnsVpn = true))
        val mode = if (cfg.localDnsUseDoh) "DoH (${cfg.localDnsDohUrl})" else "UDP (${cfg.upstreamDnsServer})"
        logStore.info("DNS-VPN", "Started Veil Local DNS Shield — $mode, IPv4+IPv6, ${cfg.localDnsBypassApps.size} bypassed apps")
    }

    fun stopLocalDnsVpn() {
        val intent = Intent(appContext, VeilDnsVpnService::class.java).apply {
            action = VeilDnsVpnService.ACTION_STOP
        }
        appContext.startService(intent)
        saveConfig(_uiState.value.config.copy(enableLocalDnsVpn = false))
        logStore.info("DNS-VPN", "Stopped Veil Local DNS Shield")
    }

    fun startBuiltInVpn() {
        val cfg = _uiState.value.config
        scope.launch {
            _uiState.update { it.copy(errorMessage = null, infoBanner = null) }
            try {
                val engineLabel = if (cfg.vpnEngine == "warp_unlimited") "Unlimited WARP" else "Firefox VPN (${cfg.vpnLocation})"
                logStore.info("VPN", "Starting Veil Built-in VPN ($engineLabel)...")
                val port = vpnEngine.startVerifiedProxy(
                    locationCode = cfg.vpnLocation,
                    bridgeUrl = cfg.vpnBridgeUrl,
                    blockTrackers = cfg.vpnBlockTrackers,
                    bypassDomains = cfg.vpnBypassDomains,
                    engine = cfg.vpnEngine,
                    warpForceHttp2 = cfg.vpnWarpForceHttp2,
                    warpEndpoint = cfg.vpnWarpEndpoint
                )
                val st = vpnEngine.status.value
                val intent = Intent(appContext, VeilDnsVpnService::class.java).apply {
                    action = VeilDnsVpnService.ACTION_START_FULL_VPN
                    putExtra(VeilDnsVpnService.EXTRA_SOCKS_PORT, port)
                    putExtra(VeilDnsVpnService.EXTRA_LOCATION_LABEL, st.locationName)
                    putStringArrayListExtra(VeilDnsVpnService.EXTRA_BYPASS_APPS, ArrayList(cfg.localDnsBypassApps))
                }
                ContextCompat.startForegroundService(appContext, intent)
                saveConfig(cfg.copy(enableLocalDnsVpn = false))
                startVpnStatsLoop()
                val transport = st.transportLabel.takeIf(String::isNotBlank)?.let { " [$it]" }.orEmpty()
                logStore.info(
                    "VPN",
                    "Veil Built-in VPN connected via ${st.locationName}$transport (${st.exitIp}, ${st.rttMs ?: 0}ms)"
                )
                _uiState.update {
                    it.copy(
                        infoBanner = "Connected to ${st.locationName}$transport (${st.exitIp}) — Zero-Leak TUN + Tracker Shield active."
                    )
                }
                delay(700L)
                refreshExit(force = true)
            } catch (t: Throwable) {
                logStore.error("VPN", "Built-in VPN connect failed: ${t.message}")
                _uiState.update { it.copy(errorMessage = t.message ?: "Unable to connect Veil VPN") }
            }
        }
    }

    fun stopBuiltInVpn() {
        vpnStatsJob?.cancel()
        vpnStatsJob = null
        val intent = Intent(appContext, VeilDnsVpnService::class.java).apply {
            action = VeilDnsVpnService.ACTION_STOP_FULL_VPN
        }
        runCatching { appContext.startService(intent) }
        vpnEngine.stopProxy()
        logStore.info("VPN", "Disconnected Veil Built-in VPN")
        _uiState.update { it.copy(infoBanner = "Veil Built-in VPN disconnected.") }
        recomputeDerivedState()
    }

    private fun startVpnStatsLoop() {
        vpnStatsJob?.cancel()
        vpnStatsJob = scope.launch {
            while (vpnEngine.status.value.state == VpnConnectionState.CONNECTED) {
                vpnEngine.refreshLiveCounters()
                delay(1_500L)
            }
        }
    }

    fun selectVpnEngine(engine: String) {
        val clean = if (engine == "firefox_vpn") "firefox_vpn" else "warp_unlimited"
        updateConfig { it.copy(vpnEngine = clean) }
        logStore.info("VPN", "Selected VPN engine: $clean")
    }

    fun selectVpnLocation(code: String) {
        updateConfig { it.copy(vpnLocation = code) }
        logStore.info("VPN", "Selected VPN exit location: $code")
    }

    fun probeVpnLocations() {
        scope.launch {
            _uiState.update { it.copy(infoBanner = "Testing latency to Veil VPN locations...") }
            val result = runCatching { vpnEngine.refreshAndProbeLocations() }
            result.onSuccess { locs ->
                val okCount = locs.count { it.reachable == true }
                logStore.info("VPN", "Probed ${locs.size} VPN locations ($okCount reachable)")
                _uiState.update {
                    it.copy(infoBanner = "Speed test complete: $okCount/${locs.size} locations reachable.")
                }
            }.onFailure { err ->
                logStore.error("VPN", "Location speed test failed: ${err.message}")
                _uiState.update { it.copy(errorMessage = "Speed test failed: ${err.message}") }
            }
        }
    }

    fun onMozillaSignedIn(account: MozillaAccount) {
        vpnEngine.setSignedInAccount(account)
        logStore.info("VPN", "Signed in to Mozilla account (${account.displayLabel()})")
        _uiState.update {
            it.copy(
                errorMessage = null,
                infoBanner = "Signed in as ${account.displayLabel()} — ready to connect Veil VPN."
            )
        }
    }

    fun importMozillaToken(rawToken: String) {
        runCatching { vpnEngine.importToken(rawToken) }
            .onSuccess { acct ->
                logStore.info("VPN", "Imported Mozilla VPN token (${acct.displayLabel()})")
                _uiState.update { it.copy(errorMessage = null, infoBanner = "Mozilla token saved.") }
            }
            .onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message ?: "Invalid Mozilla token") }
            }
    }

    fun importPairingCode(rawCode: String) {
        runCatching { vpnEngine.importPairingBundle(rawCode) }
            .onSuccess { (acct, bridgeUrl) ->
                if (!bridgeUrl.isNullOrBlank()) {
                    updateConfig { it.copy(vpnBridgeUrl = bridgeUrl, vpnEngine = "firefox_vpn") }
                } else {
                    updateConfig { it.copy(vpnEngine = "firefox_vpn") }
                }
                val who = acct?.displayLabel() ?: "Mozilla account"
                val brNote = if (!bridgeUrl.isNullOrBlank()) " + Cloudflare Bridge" else ""
                logStore.info("VPN", "Paired $who$brNote from PC")
                _uiState.update {
                    it.copy(
                        errorMessage = null,
                        infoBanner = "Paired $who$brNote from PC — tap Connect!"
                    )
                }
            }
            .onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message ?: "Invalid pairing code") }
            }
    }

    fun saveWarpEndpoint(endpoint: String) {
        updateConfig { it.copy(vpnWarpEndpoint = endpoint.trim()) }
        val msg = if (endpoint.isBlank()) "WARP endpoint reset to automatic." else "Custom WARP endpoint saved."
        _uiState.update { it.copy(errorMessage = null, infoBanner = msg) }
    }

    fun signOutMozilla() {
        if (_uiState.value.builtInVpnActive) {
            stopBuiltInVpn()
        }
        vpnEngine.signOut()
        logStore.info("VPN", "Signed out of Mozilla account")
        _uiState.update { it.copy(infoBanner = "Signed out of Mozilla account.") }
    }

    fun saveVpnBridgeUrl(url: String) {
        updateConfig { it.copy(vpnBridgeUrl = url) }
        if (url.isBlank()) {
            _uiState.update { it.copy(infoBanner = "Cloudflare Bridge cleared (direct mode).") }
        } else {
            _uiState.update { it.copy(infoBanner = "Cloudflare Bridge URL saved.") }
        }
    }

    fun testVpnBridge(raw: String) {
        if (raw.startsWith("copied:")) {
            val key = raw.removePrefix("copied:")
            _uiState.update {
                it.copy(
                    infoBanner = "Cloudflare Worker JS copied! Deploy on workers.dev, then enter https://<your-worker>.workers.dev/$key"
                )
            }
            return
        }
        val parsed = BridgeWebSocketTunnel.parseBridgeUrl(raw)
        if (parsed == null) {
            _uiState.update { it.copy(errorMessage = "Invalid Bridge URL. Expected https://<worker>.workers.dev/<key>") }
            return
        }
        scope.launch {
            val (ok, msg) = withContext(Dispatchers.IO) { BridgeWebSocketTunnel.testBridge(parsed) }
            if (ok) {
                logStore.info("VPN", "Cloudflare Bridge check: $msg")
                _uiState.update { it.copy(errorMessage = null, infoBanner = "Bridge check: $msg") }
            } else {
                logStore.warn("VPN", "Cloudflare Bridge failed: $msg")
                _uiState.update { it.copy(errorMessage = "Bridge test failed: $msg") }
            }
        }
    }

    fun pauseProtection(durationSec: Int) {
        val cur = _uiState.value
        if (pausedLayersSnapshot == null) {
            pausedLayersSnapshot = PausedLayers(
                hadKillSwitch = cur.rootKillSwitchActive,
                hadIpv6Guard = cur.rootIpv6GuardActive,
                hadWebRtcBlock = cur.rootWebRtcBlocked,
                hadLocalDnsVpn = cur.localDnsVpnActive
            )
            scope.launch {
                val tier = cur.capabilities.privilegeTier
                if (tier == PrivilegeTier.ROOT) {
                    if (cur.rootKillSwitchActive) enforcer.setRootKillSwitch(false, null, true, emptyList(), tier)
                    if (cur.rootIpv6GuardActive) enforcer.setRootIpv6Guard(false, null, tier)
                    if (cur.rootWebRtcBlocked) enforcer.setRootWebRtcBlock(false, tier)
                }
                if (cur.localDnsVpnActive) {
                    val stopIntent = Intent(appContext, VeilDnsVpnService::class.java).apply {
                        action = VeilDnsVpnService.ACTION_STOP
                    }
                    appContext.startService(stopIntent)
                }
            }
        }

        _uiState.update {
            it.copy(
                pausedRemainingSec = durationSec,
                rootKillSwitchActive = false,
                rootIpv6GuardActive = false,
                rootWebRtcBlocked = false
            )
        }
        logStore.warn("PAUSE", "Protection paused for ${durationSec / 60} min (auto-resume armed)")
        recomputeDerivedState()

        pauseTimerJob?.cancel()
        pauseTimerJob = scope.launch {
            var remaining = durationSec
            while (remaining > 0) {
                delay(1_000L)
                remaining--
                _uiState.update { it.copy(pausedRemainingSec = remaining) }
                if (remaining == 60) {
                    logStore.warn("PAUSE", "Protection will auto-resume in 60 seconds")
                }
                if (remaining % 15 == 0 || remaining <= 5) {
                    recomputeDerivedState()
                }
            }
            resumeProtection()
        }
    }

    fun extendPause(extraSec: Int = 5 * 60) {
        val cur = _uiState.value.pausedRemainingSec
        if (cur > 0) {
            pauseProtection(cur + extraSec)
        }
    }

    fun resumeProtection() {
        pauseTimerJob?.cancel()
        pauseTimerJob = null
        val snap = pausedLayersSnapshot
        pausedLayersSnapshot = null
        _uiState.update { it.copy(pausedRemainingSec = 0) }
        logStore.info("PAUSE", "Resuming Veil protection layers")

        if (snap != null) {
            scope.launch {
                if (snap.hadKillSwitch) setRootKillSwitch(true)
                if (snap.hadIpv6Guard) setRootIpv6Guard(true)
                if (snap.hadWebRtcBlock) setRootWebRtcBlock(true)
                if (snap.hadLocalDnsVpn && prepareLocalDnsVpn() == null) {
                    startLocalDnsVpn()
                }
            }
        }
        recomputeDerivedState()
    }

    fun restoreAllDefaults() {
        pauseTimerJob?.cancel()
        pauseTimerJob = null
        pausedLayersSnapshot = null
        scope.launch {
            _uiState.update { it.copy(isBusyAction = true) }
            if (_uiState.value.builtInVpnActive) {
                stopBuiltInVpn()
            }
            if (_uiState.value.localDnsVpnActive) {
                stopLocalDnsVpn()
            }
            val notes = enforcer.restoreAllDefaults(_uiState.value.capabilities.privilegeTier)
            blocklistManager.clearRemoteCache()
            blocklistManager.updateCustomRules(emptyList(), emptyList())
            val fresh = VeilConfig()
            saveConfig(fresh)
            val hygiene = enforcer.readPrivacyHygiene(_uiState.value.capabilities.privilegeTier)
            _uiState.update {
                it.copy(
                    isBusyAction = false,
                    pausedRemainingSec = 0,
                    rootHostsActive = false,
                    rootKillSwitchActive = false,
                    rootIpv6GuardActive = false,
                    rootWebRtcBlocked = false,
                    blocklistRuleCount = blocklistManager.ruleCount(),
                    privacyHygiene = hygiene,
                    activeOsTz = enforcer.getActiveOsTimezone(),
                    autoTimeZoneEnabled = enforcer.isAutoTimeZoneEnabled(),
                    osLocationEnabled = enforcer.isLocationEnabled(),
                    errorMessage = null,
                    infoBanner = notes.joinToString(" • ")
                )
            }
            logStore.info("RESTORE", notes.joinToString(" | "))
            recomputeDerivedState()
        }
    }

    fun checkForUpdates() {
        if (_uiState.value.isCheckingUpdate) return
        scope.launch {
            _uiState.update { it.copy(isCheckingUpdate = true) }
            val res = withContext(Dispatchers.IO) {
                runCatching { UpdateChecker.checkForUpdates() }
            }
            res.onSuccess { upd ->
                _uiState.update {
                    it.copy(
                        isCheckingUpdate = false,
                        updateResult = upd,
                        infoBanner = if (upd.updateAvailable) {
                            "Veil v${upd.latestVersion} is available (current v${upd.currentVersion})."
                        } else {
                            "Veil v${upd.currentVersion} is up to date."
                        }
                    )
                }
                logStore.info("UPDATE", "Latest release: v${upd.latestVersion} (updateAvailable=${upd.updateAvailable})")
            }.onFailure { err ->
                _uiState.update {
                    it.copy(isCheckingUpdate = false, errorMessage = "Update check failed: ${err.message}")
                }
            }
        }
    }

    fun handleFixAction(action: String) {
        when (action) {
            "refresh_ip" -> refreshExit(force = true)
            "sync_timezone" -> syncTimezoneToExit()
            "open_private_dns_settings" -> AndroidSettingsNavigator.openPrivateDnsSettings(appContext)
            "configure_private_dns" -> setPrivateDns("hostname", _uiState.value.config.preferredPrivateDnsHost)
            "block_bg_scanning" -> setBackgroundScanningGuard(true)
            "open_vpn_settings" -> AndroidSettingsNavigator.openVpnSettings(appContext)
            "open_location_settings" -> AndroidSettingsNavigator.openLocationSettings(appContext)
            "open_shizuku" -> AndroidSettingsNavigator.openShizukuOrGuide(appContext)
            "enable_webrtc_block" -> {
                if (_uiState.value.capabilities.canEnforceWebRtcUdpBlock) {
                    setRootWebRtcBlock(true)
                } else {
                    _uiState.update {
                        it.copy(infoBanner = "Use Veil's Shielded Browser tab to block WebRTC without root, or connect a full VPN.")
                    }
                }
            }
            "enable_ipv6_guard" -> {
                if (_uiState.value.capabilities.canEnforceIpv6Firewall) {
                    setRootIpv6Guard(true)
                } else {
                    AndroidSettingsNavigator.openVpnSettings(appContext)
                }
            }
            "reapply_layers" -> {
                if (_uiState.value.capabilities.canEditSystemHosts && _uiState.value.config.enableRootHostsBlocker) {
                    setRootHostsBlocker(true)
                } else {
                    refreshSystemAndPrivileges(triggerExitRefresh = true)
                }
            }
        }
    }

    fun dismissError() = _uiState.update { it.copy(errorMessage = null) }
    fun dismissInfo() = _uiState.update { it.copy(infoBanner = null) }

    fun buildEnforcementStatus(cur: VeilUiState = _uiState.value): EnforcementStatus = EnforcementStatus(
        activeOsTz = cur.activeOsTz,
        autoTimeZoneEnabled = cur.autoTimeZoneEnabled,
        locationEnabled = cur.osLocationEnabled,
        hostsBlockerActive = cur.rootHostsActive,
        killSwitchActive = cur.rootKillSwitchActive,
        ipv6GuardActive = cur.rootIpv6GuardActive,
        webrtcUdpBlocked = cur.rootWebRtcBlocked,
        localDnsVpnActive = cur.localDnsVpnActive,
        localDnsBlockedCount = cur.localDnsBlockedCount,
        thirdPartyVpnActive = cur.thirdPartyVpnActive,
        activeVpnInterface = cur.activeVpnInterface,
        privateDnsMode = cur.capabilities.privateDnsMode,
        privateDnsSpecifier = cur.capabilities.privateDnsSpecifier,
        pausedRemainingSec = cur.pausedRemainingSec,
        privilegeTier = cur.capabilities.privilegeTier,
        hygiene = cur.privacyHygiene,
        localDnsDohEnabled = cur.config.localDnsUseDoh
    )

    private fun recomputeDerivedState() {
        _uiState.update { cur ->
            val tzCheck = LeakDiagnostics.checkTimezoneParity(cur.exitInfo, cur.activeOsTz)
            val tzMatches = tzCheck.status == DiagnosticStatus.PASS

            val pills = buildHealthPills(cur, tzMatches)
            val hasFailDiag = cur.diagnosticsReport?.overall == DiagnosticStatus.FAIL

            val (shieldState, title, subtitle) = when {
                cur.pausedRemainingSec > 0 -> {
                    val mins = cur.pausedRemainingSec / 60
                    val secs = cur.pausedRemainingSec % 60
                    Triple(
                        ShieldState.PAUSED,
                        "Paused (%02d:%02d remaining)".format(mins, secs),
                        "Network enforcement layers paused temporarily; auto-resume armed."
                    )
                }
                cur.exitInfo == null && cur.errorMessage != null -> Triple(
                    ShieldState.OFFLINE,
                    if (detector.rateLimited) "Rate-Limited" else "Offline / Unreachable",
                    cur.errorMessage
                )
                cur.exitInfo == null -> Triple(
                    ShieldState.UNPROTECTED,
                    "Probing Exit IP...",
                    "Checking network transport and VPN exit geolocation."
                )
                !tzMatches || hasFailDiag -> Triple(
                    ShieldState.PARTIAL,
                    if (!tzMatches) "Partial — Timezone Mismatch" else "Partial — Leak Alert",
                    if (!tzMatches) {
                        "Android is ${cur.activeOsTz}, exit is ${cur.exitInfo.ianaTz} (${cur.exitInfo.utcOffset})."
                    } else {
                        "Leak Self-Test flagged an issue — review Diagnostics tab."
                    }
                )
                cur.builtInVpnActive || cur.thirdPartyVpnActive || cur.localDnsVpnActive || cur.rootKillSwitchActive || cur.rootHostsActive -> Triple(
                    ShieldState.PROTECTED,
                    if (cur.builtInVpnActive) "Protected • Veil VPN" else "Protected",
                    "${cur.exitInfo.countryCode} • ${cur.exitInfo.ip} • Timezone aligned (${cur.activeOsTz})"
                )
                else -> Triple(
                    ShieldState.UNPROTECTED,
                    "Monitor Active (No VPN)",
                    "Exit ${cur.exitInfo.ip} (${cur.exitInfo.countryCode}) — connect a VPN or enable Veil DNS Shield."
                )
            }

            cur.copy(
                timezoneMatches = tzMatches,
                shieldState = shieldState,
                shieldTitle = title,
                shieldSubtitle = subtitle,
                healthPills = pills
            )
        }
        requestTileRefresh()
        VeilShieldWidgetProvider.updateAllWidgets(appContext, _uiState.value)
    }

    private fun buildHealthPills(cur: VeilUiState, tzMatches: Boolean): List<LayerPill> {
        val tier = cur.capabilities.privilegeTier
        val tzPill = when {
            cur.exitInfo == null -> LayerPill("timezone", "Timezone", LayerHealthState.OFF, "Waiting for exit IP", "refresh_ip")
            tzMatches -> LayerPill("timezone", "Timezone", LayerHealthState.ACTIVE, "Aligned (${cur.activeOsTz})")
            else -> LayerPill("timezone", "Timezone", LayerHealthState.DRIFTED, "Mismatch -> ${cur.exitInfo.ianaTz}", "sync_timezone")
        }

        val vpnPill = when {
            cur.builtInVpnActive -> LayerPill(
                "vpn",
                "Veil VPN",
                LayerHealthState.ACTIVE,
                "${cur.vpnStatus.locationName.ifBlank { "Connected" }} (${cur.vpnStatus.exitIp.ifBlank { "TUN" }})"
            )
            cur.rootKillSwitchActive -> LayerPill("vpn", "Kill Switch", LayerHealthState.ACTIVE, "VEIL_KS ON (UID safe)")
            cur.thirdPartyVpnActive && cur.privacyHygiene?.alwaysOnVpnLockdown == true ->
                LayerPill("vpn", "VPN Lockdown", LayerHealthState.ACTIVE, "Always-On + Lockdown", "open_vpn_settings")
            cur.thirdPartyVpnActive -> LayerPill("vpn", "VPN", LayerHealthState.ACTIVE, "Active (${cur.activeVpnInterface ?: "tun"})", "open_vpn_settings")
            else -> LayerPill("vpn", "VPN", LayerHealthState.OFF, "No VPN active", "open_vpn_settings")
        }

        val dnsPill = when {
            cur.builtInVpnActive ->
                LayerPill("dns", "In-Tunnel DNS", LayerHealthState.ACTIVE, "DoH + sinkhole (${cur.localDnsBlockedCount} blocked)")
            cur.capabilities.privateDnsMode == "hostname" ->
                LayerPill("dns", "Private DNS", LayerHealthState.ACTIVE, cur.capabilities.privateDnsSpecifier, "configure_private_dns")
            cur.localDnsVpnActive ->
                LayerPill("dns", "DNS Shield", LayerHealthState.ACTIVE, "${if (cur.config.localDnsUseDoh) "DoH" else "UDP"} (${cur.localDnsBlockedCount} blocked)")
            cur.capabilities.privateDnsMode == "automatic" ->
                LayerPill("dns", "Private DNS", LayerHealthState.READ_ONLY, "Auto (Opportunistic)", "configure_private_dns")
            else ->
                LayerPill("dns", "Private DNS", LayerHealthState.DRIFTED, "Off — tap to harden", "configure_private_dns")
        }

        val trackersPill = when {
            cur.builtInVpnActive && cur.config.vpnBlockTrackers ->
                LayerPill("trackers", "Trackers", LayerHealthState.ACTIVE, "VPN Shield (${cur.blocklistRuleCount} rules)")
            cur.rootHostsActive -> LayerPill("trackers", "Trackers", LayerHealthState.ACTIVE, "Root /etc/hosts ON")
            cur.localDnsVpnActive -> LayerPill("trackers", "Trackers", LayerHealthState.ACTIVE, "DNS Shield (${cur.blocklistRuleCount} rules)")
            cur.config.browserBlockTrackers -> LayerPill("trackers", "Trackers", LayerHealthState.READ_ONLY, "Browser (${cur.blocklistRuleCount} rules)")
            else -> LayerPill("trackers", "Trackers", LayerHealthState.OFF, "Off")
        }

        val ipv6Pill = when {
            cur.rootIpv6GuardActive -> LayerPill("ipv6", "IPv6", LayerHealthState.ACTIVE, "ip6tables Guard ON")
            cur.diagnosticsReport?.checks?.firstOrNull { it.key == "ipv6" }?.status == DiagnosticStatus.PASS ->
                LayerPill("ipv6", "IPv6", LayerHealthState.ACTIVE, "Verified safe")
            cur.diagnosticsReport?.checks?.firstOrNull { it.key == "ipv6" }?.status == DiagnosticStatus.FAIL ->
                LayerPill("ipv6", "IPv6", LayerHealthState.DRIFTED, "Leak detected", "enable_ipv6_guard")
            else -> LayerPill("ipv6", "IPv6", LayerHealthState.READ_ONLY, "Run Self-Test")
        }

        val bgScanOn = cur.privacyHygiene?.wifiScanAlwaysEnabled == true || cur.privacyHygiene?.bleScanAlwaysEnabled == true
        val locPill = when {
            cur.osLocationEnabled == false && !bgScanOn ->
                LayerPill("location", "Location", LayerHealthState.ACTIVE, "Location & Scans OFF", "open_location_settings")
            bgScanOn ->
                LayerPill("location", "Bg Scans", LayerHealthState.DRIFTED, "Wi-Fi/BLE scan ON", "block_bg_scanning")
            cur.osLocationEnabled == true ->
                LayerPill(
                    "location",
                    "Location",
                    if (cur.capabilities.canToggleLocation) LayerHealthState.OFF else LayerHealthState.READ_ONLY,
                    "OS Location ON",
                    "open_location_settings"
                )
            else -> LayerPill("location", "Location", LayerHealthState.READ_ONLY, "Check Settings", "open_location_settings")
        }

        val webrtcPill = when {
            cur.rootWebRtcBlocked -> LayerPill("webrtc", "WebRTC", LayerHealthState.ACTIVE, "UDP + Browser Blocked")
            cur.diagnosticsReport?.checks?.firstOrNull { it.key == "webrtc_stun" }?.status == DiagnosticStatus.FAIL ->
                LayerPill("webrtc", "WebRTC", LayerHealthState.DRIFTED, "STUN leak detected", "enable_webrtc_block")
            cur.config.browserBlockWebRtc -> LayerPill("webrtc", "WebRTC", LayerHealthState.READ_ONLY, "Browser Hardened")
            else -> LayerPill("webrtc", "WebRTC", LayerHealthState.OFF, "Off")
        }

        val privPill = when (tier) {
            PrivilegeTier.ROOT -> LayerPill("priv", "Root", LayerHealthState.ACTIVE, "su Full Parity")
            PrivilegeTier.SHIZUKU -> LayerPill("priv", "Shizuku", LayerHealthState.ACTIVE, "ADB Shell Connected")
            PrivilegeTier.STANDARD -> LayerPill("priv", "Standard", LayerHealthState.READ_ONLY, "Non-Root Mode", "open_shizuku")
        }

        return listOf(tzPill, vpnPill, dnsPill, trackersPill, ipv6Pill, locPill, webrtcPill, privPill)
    }

    private fun requestTileRefresh() {
        runCatching {
            TileService.requestListeningState(
                appContext,
                ComponentName(appContext, VeilQuickSettingsTile::class.java)
            )
        }
    }
}
