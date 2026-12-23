package dev.veil.android.platform

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.provider.Settings
import java.util.concurrent.atomic.AtomicBoolean

data class NetworkSnapshot(
    val connected: Boolean,
    val transportLabel: String,
    val thirdPartyVpnActive: Boolean,
    val vpnInterfaceName: String?,
    val privateDnsMode: String,
    val privateDnsSpecifier: String,
    val networkKey: String
)

/**
 * Event-driven Android ConnectivityManager.NetworkCallback monitor detecting Wi-Fi/Cellular/VPN
 * route transitions and Private DNS configuration without wasteful fixed polling.
 */
class NetworkEventMonitor(
    private val context: Context,
    private val isVeilOwnVpnRunning: () -> Boolean,
    private val isVeilFullVpnRunning: () -> Boolean = { false },
    private val onNetworkChanged: (String, NetworkSnapshot) -> Unit
) {
    private val cm: ConnectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val registered = AtomicBoolean(false)

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            onNetworkChanged("network_available", snapshot())
        }

        override fun onLost(network: Network) {
            onNetworkChanged("network_lost", snapshot())
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            onNetworkChanged("capabilities_changed", snapshot())
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            onNetworkChanged("link_changed", snapshot())
        }
    }

    fun start() {
        if (!registered.compareAndSet(false, true)) return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching {
            cm.registerNetworkCallback(request, callback)
        }.onFailure {
            registered.set(false)
        }
    }

    fun stop() {
        if (!registered.compareAndSet(true, false)) return
        runCatching {
            cm.unregisterNetworkCallback(callback)
        }
    }

    fun snapshot(): NetworkSnapshot {
        val activeNetwork = cm.activeNetwork
        val activeCaps = activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val activeLinks = activeNetwork?.let { cm.getLinkProperties(it) }

        var vpnIface: String? = null
        var anyVpnTransport = false

        @Suppress("DEPRECATION")
        val allNetworks = runCatching { cm.allNetworks }.getOrDefault(emptyArray())
        for (net in allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                anyVpnTransport = true
                val iface = cm.getLinkProperties(net)?.interfaceName
                if (!iface.isNullOrBlank()) {
                    vpnIface = iface
                }
            }
        }
        if (activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) {
            anyVpnTransport = true
            vpnIface = activeLinks?.interfaceName ?: vpnIface
        }

        val ownFullVpn = isVeilFullVpnRunning()
        val ownVpn = isVeilOwnVpnRunning() || ownFullVpn
        val thirdPartyVpn = anyVpnTransport && !ownVpn

        val transportLabel = when {
            activeCaps == null -> "Offline"
            activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ->
                when {
                    ownFullVpn -> "Veil Built-in VPN"
                    ownVpn -> "Veil DNS Shield"
                    else -> "VPN (${vpnIface ?: "tun"})"
                }
            activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cellular"
            activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            else -> "Connected"
        }

        val privateDnsMode = readPrivateDnsMode()
        val privateDnsSpec = readPrivateDnsSpecifier()
        val netKey = buildString {
            append(activeNetwork?.toString() ?: "none")
            append("|")
            append(transportLabel)
            append("|")
            append(vpnIface ?: "novpn")
            append("|")
            append(activeLinks?.dnsServers?.joinToString(",") { it.hostAddress.orEmpty() } ?: "")
        }

        return NetworkSnapshot(
            connected = activeCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true,
            transportLabel = transportLabel,
            thirdPartyVpnActive = thirdPartyVpn,
            vpnInterfaceName = vpnIface,
            privateDnsMode = privateDnsMode,
            privateDnsSpecifier = privateDnsSpec,
            networkKey = netKey
        )
    }

    private fun readPrivateDnsMode(): String {
        val raw = runCatching {
            Settings.Global.getString(context.contentResolver, "private_dns_mode")
        }.getOrNull()?.trim()?.lowercase()
        return when (raw) {
            "off" -> "off"
            "opportunistic", null, "" -> "automatic"
            "hostname" -> "hostname"
            else -> raw
        }
    }

    private fun readPrivateDnsSpecifier(): String = runCatching {
        Settings.Global.getString(context.contentResolver, "private_dns_specifier")?.trim().orEmpty()
    }.getOrDefault("")
}
