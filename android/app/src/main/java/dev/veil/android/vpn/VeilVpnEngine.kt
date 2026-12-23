package dev.veil.android.vpn

import android.content.Context
import dev.veil.android.core.BlocklistManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import java.io.File
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.TimeUnit

/**
 * Stateful Android Built-in VPN engine coordinating Mozilla FxA auth, Guardian proxy passes,
 * Remote Settings locations, live RTT probing, and VeilSocksProxyServer.
 */
class VeilVpnEngine(
    context: Context,
    private val blocklistManager: BlocklistManager,
    private val onDnsQueryLogged: (domain: String, blocked: Boolean, upstream: String) -> Unit
) {
    val authManager = FxaAuthManager(
        storeFile = File(context.filesDir, "veil_vpn_auth.json"),
        webViewFallback = WebViewFxaExchanger(context.applicationContext)::post
    )
    val guardian = GuardianClient(cacheFile = File(context.filesDir, "veil_vpn_servers.json"))

    private val _status = MutableStateFlow(VpnRuntimeStatus())
    val status: StateFlow<VpnRuntimeStatus> = _status.asStateFlow()

    private val _locations = MutableStateFlow<List<VpnLocation>>(GuardianClient.FALLBACK_LOCATIONS)
    val locations: StateFlow<List<VpnLocation>> = _locations.asStateFlow()

    @Volatile
    private var account: MozillaAccount? = authManager.loadAccount()

    @Volatile
    private var currentPass: ProxyPass? = null

    @Volatile
    private var currentQuota: QuotaUsage? = null

    @Volatile
    private var proxyServer: VeilSocksProxyServer? = null

    @Volatile
    private var activeBridgeUrl: String? = null

    init {
        refreshAccountStatus()
    }

    fun refreshAccountStatus() {
        val acct = account
        _status.update {
            it.copy(
                accountLabel = acct?.displayLabel() ?: "Not signed in",
                authenticated = acct?.isAuthenticated == true,
                quota = currentQuota
            )
        }
    }

    fun setSignedInAccount(newAccount: MozillaAccount) {
        account = newAccount
        authManager.saveAccount(newAccount)
        currentPass = null
        refreshAccountStatus()
    }

    fun importToken(rawToken: String): MozillaAccount {
        val clean = rawToken.trim()
        val acct = when {
            clean.length == 64 && clean.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' } ->
                MozillaAccount(sessionToken = clean.lowercase(), source = "imported", verified = true)
            clean.count { it == '.' } == 2 && clean.length > 40 ->
                MozillaAccount(staticAccessToken = clean, source = "imported", verified = true)
            else -> throw IllegalArgumentException(
                "Expected a 64-character hex Mozilla sessionToken or OAuth JWT access token."
            )
        }
        setSignedInAccount(acct)
        return acct
    }

    fun signOut() {
        stopProxy()
        account?.sessionToken?.let { authManager.forgetCachedToken(it) }
        account = null
        currentPass = null
        currentQuota = null
        authManager.saveAccount(null)
        _status.value = VpnRuntimeStatus()
    }

    suspend fun refreshAndProbeLocations(): List<VpnLocation> = withContext(Dispatchers.IO) {
        val fetched = guardian.fetchLocations()
        val probed = guardian.probeLocationsConcurrent(fetched)
        _locations.value = probed
        probed
    }

    private fun obtainFreshPass(
        force: Boolean = false,
        bridgeUrl: String? = activeBridgeUrl
    ): String {
        val acct = account?.takeIf { it.isAuthenticated }
            ?: throw FxaAuthException("Sign in to a free Mozilla account first.")
        val cached = currentPass
        if (!force && cached != null && !guardian.shouldRotate(cached)) {
            return cached.token
        }
        val activeProxyPort = proxyServer?.takeIf { it.isRunning }?.boundPort?.takeIf { it > 0 }
        val access = authManager.getAccessToken(
            acct,
            forceRefresh = force,
            bridgeUrl = bridgeUrl,
            proxyPort = activeProxyPort
        )
        val (pass, quota) = try {
            guardian.fetchPass(access.token, bridgeUrl = bridgeUrl, proxyPort = activeProxyPort)
        } catch (e: GuardianException) {
            if (e.statusCode == 401 && !force) {
                acct.sessionToken?.let { authManager.forgetCachedToken(it) }
                val freshAccess = authManager.getAccessToken(
                    acct,
                    forceRefresh = true,
                    bridgeUrl = bridgeUrl,
                    proxyPort = activeProxyPort
                )
                guardian.fetchPass(freshAccess.token, bridgeUrl = bridgeUrl, proxyPort = activeProxyPort)
            } else {
                throw e
            }
        }
        currentPass = pass
        if (quota != null) currentQuota = quota
        return pass.token
    }

    /**
     * Prepare & pre-flight verify the local SOCKS5/HTTP proxy on 127.0.0.1:<port> before
     * activating Android VpnService + hev-socks5-tunnel.
     */
    suspend fun startVerifiedProxy(
        locationCode: String,
        bridgeUrl: String,
        blockTrackers: Boolean,
        bypassDomains: List<String>
    ): Int = withContext(Dispatchers.IO) {
        stopProxy()
        val normBridge = if (bridgeUrl.isNotBlank()) {
            BridgeWebSocketTunnel.parseBridgeUrl(bridgeUrl)
                ?: throw IllegalArgumentException("Invalid Cloudflare Bridge URL")
        } else null
        activeBridgeUrl = normBridge

        _status.update {
            it.copy(
                state = VpnConnectionState.CONNECTING,
                locationCode = locationCode,
                error = ""
            )
        }

        try {
            // 1. Obtain Guardian pass & quota.
            obtainFreshPass(force = false, bridgeUrl = normBridge)

            // 2. Refresh server list if needed & choose target server.
            val locs = runCatching { guardian.fetchLocations(bridgeUrl = normBridge) }
                .getOrDefault(_locations.value)
            _locations.value = locs
            val (chosenLoc, chosenServer) = pickLocation(locationCode, locs, normBridge)

            // 3. Start local SOCKS5/HTTP proxy.
            val proxy = VeilSocksProxyServer(
                server = chosenServer,
                passProvider = { obtainFreshPass(force = false, bridgeUrl = normBridge) },
                onPassRefused = { tok -> guardian.markPassRefused(tok) },
                isDomainBlocked = { host -> blockTrackers && blocklistManager.isBlocked(host) },
                onQueryLogged = onDnsQueryLogged,
                bridgeUrl = normBridge,
                bypassDomains = bypassDomains.map { it.trim().lowercase() }.filter(String::isNotEmpty).toSet(),
                listenHost = "127.0.0.1",
                requestedPort = 0
            )
            val port = proxy.start()
            proxyServer = proxy

            // 4. Pre-flight live tunnel egress check BEFORE stealing device routes!
            val t0 = System.nanoTime()
            val exitIp = verifyProxyEgress(port)
                ?: run {
                    stopProxy()
                    throw IllegalStateException(
                        "Server ${chosenLoc.name} did not respond. Try another location or add a Cloudflare Bridge."
                    )
                }
            val rtt = chosenLoc.rttMs ?: ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)

            _status.update {
                it.copy(
                    state = VpnConnectionState.CONNECTED,
                    locationCode = chosenLoc.code,
                    locationName = chosenLoc.name,
                    serverHost = chosenServer.hostname,
                    exitIp = exitIp,
                    rttMs = rtt,
                    proxyPort = port,
                    viaBridge = !chosenServer.viaBridge.isNullOrBlank(),
                    quota = currentQuota,
                    accountLabel = account?.displayLabel() ?: "Not signed in",
                    authenticated = account?.isAuthenticated == true,
                    error = ""
                )
            }
            port
        } catch (t: Throwable) {
            stopProxy()
            _status.update {
                it.copy(
                    state = VpnConnectionState.ERROR,
                    error = t.message ?: t.toString(),
                    quota = currentQuota
                )
            }
            throw t
        }
    }

    private suspend fun pickLocation(
        code: String,
        locs: List<VpnLocation>,
        bridgeUrl: String?
    ): Pair<VpnLocation, VpnServer> {
        if (code.equals("fastest", ignoreCase = true)) {
            val candidates = locs.filter { it.free && it.servers.isNotEmpty() }.ifEmpty { locs }
            val probed = guardian.probeLocationsConcurrent(candidates)
            val probedByCode = probed.associateBy { it.code }
            _locations.value = locs.map { probedByCode[it.code] ?: it }
            val fastest = probed.filter { it.free && it.reachable == true && it.rttMs != null }
                .minByOrNull { it.rttMs ?: Int.MAX_VALUE }
            if (fastest != null && fastest.servers.isNotEmpty()) {
                return fastest to fastest.servers.first()
            }
            val fallback = probed.firstOrNull { it.code == "REC" && it.servers.isNotEmpty() }
                ?: probed.first { it.servers.isNotEmpty() }
            val srv = fallback.servers.first().let { s -> if (bridgeUrl != null) s.copy(viaBridge = bridgeUrl) else s }
            return fallback to srv
        }
        val matched = locs.firstOrNull { it.code.equals(code, ignoreCase = true) && it.servers.isNotEmpty() }
            ?: locs.first { it.servers.isNotEmpty() }
        val srv = matched.servers.first().let { s ->
            if (bridgeUrl != null && matched.reachable == false) s.copy(viaBridge = bridgeUrl) else s
        }
        return matched to srv
    }

    private fun verifyProxyEgress(port: Int): String? {
        val client = OkHttpClient.Builder()
            .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port)))
            .protocols(listOf(Protocol.HTTP_1_1))
            .connectTimeout(12, TimeUnit.SECONDS)
            .readTimeout(12, TimeUnit.SECONDS)
            .followRedirects(false)
            .build()
        for (url in listOf("https://api.ipify.org", "https://1.1.1.1/cdn-cgi/trace")) {
            val ip = runCatching {
                client.newCall(Request.Builder().url(url).get().build()).execute().use { resp ->
                    if (!resp.isSuccessful) return@use null
                    val body = resp.body?.string()?.trim().orEmpty()
                    if (body.contains("ip=")) {
                        body.lines().firstOrNull { it.startsWith("ip=") }?.substringAfter("ip=")?.trim()
                    } else {
                        body.lines().firstOrNull()?.trim()?.takeIf(String::isNotEmpty)
                    }
                }
            }.getOrNull()
            if (!ip.isNullOrBlank()) return ip
        }
        return null
    }

    fun refreshLiveCounters() {
        val p = proxyServer ?: return
        _status.update {
            it.copy(
                bytesUp = p.bytesUp.get(),
                bytesDown = p.bytesDown.get(),
                blockedTrackers = p.blockedTrackers.get(),
                quota = currentQuota
            )
        }
    }

    fun stopProxy() {
        proxyServer?.stop()
        proxyServer = null
        _status.update {
            it.copy(
                state = VpnConnectionState.DISCONNECTED,
                proxyPort = 0,
                exitIp = "",
                rttMs = null,
                error = ""
            )
        }
    }
}
