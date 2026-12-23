package dev.veil.android.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import dev.veil.android.MainActivity
import dev.veil.android.R
import dev.veil.android.VeilApplication
import dev.veil.android.core.DnsQueryLogEntry
import dev.veil.android.core.TrackerBlocklist
import dev.veil.android.core.UpdateChecker
import dev.veil.android.vpn.DnsPacketHandler
import hev.htproxy.TProxyService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Opt-in local DNS-sinkhole VpnService supporting:
 * - Both IPv4 (10.215.173.2/32) and IPv6 (fd66:7665:696c::2/128) DNS interception
 * - Encrypted DNS-over-HTTPS (DoH RFC 8484) upstream with static bootstrap IPs (no DNS loop)
 * - Fallback to protect()-ed UDP forwarding
 * - Dynamic BlocklistManager (curated feeds + custom block/allow overrides)
 * - Per-app split-tunnel bypass via addDisallowedApplication
 * - Live recent DNS query log StateFlow
 */
class VeilDnsVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    private var forwardPool: ExecutorService? = null
    private val running = AtomicBoolean(false)

    private var upstreamDnsIp: String = "1.1.1.1"
    private var useDoh: Boolean = true
    private var dohUrl: String = DEFAULT_DOH_URL
    private var bypassApps: List<String> = emptyList()
    private var fullVpnMode: Boolean = false
    private var fullVpnSocksPort: Int = 0
    private var fullVpnLocationLabel: String = "Veil Built-in VPN"
    private var tproxyStarted: Boolean = false

    private val timeFmt = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneOffset.UTC)

    private val dohClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(4, TimeUnit.SECONDS)
            .writeTimeout(4, TimeUnit.SECONDS)
            .followRedirects(false)
            .dns(BootstrapDohDns())
            .build()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP, ACTION_STOP_FULL_VPN -> {
                stopVpn()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START_FULL_VPN -> {
                val port = intent.getIntExtra(EXTRA_SOCKS_PORT, 0)
                if (port !in 1..65535) {
                    stopVpn()
                    stopSelf()
                    return START_NOT_STICKY
                }
                fullVpnSocksPort = port
                fullVpnLocationLabel = intent.getStringExtra(EXTRA_LOCATION_LABEL)
                    ?.ifBlank { "Veil Built-in VPN" } ?: "Veil Built-in VPN"
                bypassApps = intent.getStringArrayListExtra(EXTRA_BYPASS_APPS) ?: emptyList()
                if (running.get()) {
                    stopVpn()
                }
                startFullVpn()
                return START_STICKY
            }
            else -> {
                upstreamDnsIp = intent?.getStringExtra(EXTRA_UPSTREAM_DNS)?.ifBlank { "1.1.1.1" } ?: "1.1.1.1"
                useDoh = intent?.getBooleanExtra(EXTRA_USE_DOH, true) ?: true
                dohUrl = intent?.getStringExtra(EXTRA_DOH_URL)?.ifBlank { DEFAULT_DOH_URL } ?: DEFAULT_DOH_URL
                bypassApps = intent?.getStringArrayListExtra(EXTRA_BYPASS_APPS) ?: emptyList()
                // Restart tunnel cleanly if config changed while running.
                if (running.get()) {
                    stopVpn()
                }
                startVpn()
                return START_STICKY
            }
        }
    }

    private fun startFullVpn() {
        if (running.getAndSet(true)) return
        fullVpnMode = true
        ensureNotificationChannel()
        startForeground(NOTIF_ID, buildNotification())

        try {
            val builder = Builder()
                .setSession("Veil Built-in VPN")
                .setMtu(8500)
                .addAddress(FULL_VPN_IPV4, 32)
                .addDnsServer(FULL_VPN_DNS_IPV4)
                .addRoute("0.0.0.0", 0)
                .setBlocking(false)

            runCatching {
                builder.addAddress(FULL_VPN_IPV6, 128)
                builder.addRoute("::", 0)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            // Exclude Veil itself so FxA/Guardian/Fastly/Bridge upstream sockets bypass TUN cleanly.
            runCatching { builder.addDisallowedApplication(packageName) }
            for (pkg in bypassApps) {
                runCatching { builder.addDisallowedApplication(pkg) }
            }

            val pfd = builder.establish()
            if (pfd == null) {
                running.set(false)
                fullVpnMode = false
                _isRunning.value = false
                _isFullVpnRunning.value = false
                stopSelf()
                return
            }

            val configFile = File(cacheDir, "hev_tunnel.yml")
            val yml = buildString {
                appendLine("tunnel:")
                appendLine("  mtu: 8500")
                appendLine("  ipv4: $FULL_VPN_IPV4")
                appendLine("  ipv6: '$FULL_VPN_IPV6'")
                appendLine()
                appendLine("socks5:")
                appendLine("  port: $fullVpnSocksPort")
                appendLine("  address: 127.0.0.1")
                appendLine("  udp: 'udp'")
                appendLine()
                appendLine("mapdns:")
                appendLine("  address: $FULL_VPN_DNS_IPV4")
                appendLine("  port: 53")
                appendLine("  network: 100.64.0.0")
                appendLine("  netmask: 255.192.0.0")
                appendLine("  cache-size: 10000")
                appendLine()
                appendLine("misc:")
                appendLine("  task-stack-size: 81920")
                appendLine("  connect-timeout: 5000")
                appendLine("  read-write-timeout: 60000")
                appendLine("  log-file: stderr")
                appendLine("  log-level: warn")
            }
            configFile.writeText(yml, Charsets.UTF_8)

            tunInterface = pfd
            TProxyService.TProxyStartService(configFile.absolutePath, pfd.fd)
            tproxyStarted = true
            _isRunning.value = false
            _isFullVpnRunning.value = true
        } catch (_: Throwable) {
            stopVpn()
            stopSelf()
        }
    }

    private fun startVpn() {
        if (running.getAndSet(true)) return
        fullVpnMode = false
        ensureNotificationChannel()
        startForeground(NOTIF_ID, buildNotification())

        try {
            val builder = Builder()
                .setSession("Veil DNS Shield")
                .setMtu(1500)
                .addAddress(TUN_CLIENT_IPV4, 32)
                .addDnsServer(TUN_DNS_IPV4)
                .addRoute(TUN_DNS_IPV4, 32)
                .setBlocking(true)

            // Route synthetic IPv6 DNS address as well so IPv6 DNS queries cannot bypass the sinkhole.
            runCatching {
                builder.addAddress(TUN_CLIENT_IPV6, 128)
                builder.addDnsServer(TUN_DNS_IPV6)
                builder.addRoute(TUN_DNS_IPV6, 128)
            }

            // Always exclude Veil itself so DoH/probe sockets bypass TUN cleanly.
            runCatching { builder.addDisallowedApplication(packageName) }
            for (pkg in bypassApps) {
                runCatching { builder.addDisallowedApplication(pkg) }
            }

            val pfd = builder.establish()
            if (pfd == null) {
                running.set(false)
                _isRunning.value = false
                stopSelf()
                return
            }

            tunInterface = pfd
            _isRunning.value = true
            forwardPool = Executors.newFixedThreadPool(6)

            readerThread = Thread({ runPacketLoop(pfd) }, "VeilDnsVpnLoop").apply {
                isDaemon = true
                start()
            }
        } catch (_: Throwable) {
            stopVpn()
            stopSelf()
        }
    }

    private fun runPacketLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val writeLock = Any()
        val buffer = ByteArray(4096)
        val blocklist = (application as? VeilApplication)?.controller?.blocklistManager

        while (running.get()) {
            val len = try {
                input.read(buffer)
            } catch (_: Throwable) {
                break
            }
            if (len <= 0) continue

            val packetCopy = buffer.copyOf(len)
            val parsed = DnsPacketHandler.parseUdpDns(packetCopy, len) ?: continue

            val blocked = if (blocklist != null) {
                blocklist.isBlocked(parsed.queryDomain)
            } else {
                TrackerBlocklist.isBlockedDomain(parsed.queryDomain)
            }

            if (blocked) {
                val sinkholeDns = DnsPacketHandler.buildSinkholeDnsResponse(parsed)
                val respPacket = DnsPacketHandler.wrapUdpDnsResponse(parsed, sinkholeDns)
                val totalBlocked = blockedCounter.incrementAndGet()
                _blockedCount.value = totalBlocked
                _lastBlockedDomain.value = parsed.queryDomain
                recordQuery(parsed.queryDomain, parsed.queryTypeLabel, blocked = true, upstream = "sinkhole")
                synchronized(writeLock) {
                    runCatching { output.write(respPacket) }
                }
            } else {
                forwardPool?.execute {
                    var modeLabel = "UDP"
                    var upstreamResp: ByteArray? = null
                    if (useDoh) {
                        upstreamResp = forwardDnsOverHttps(parsed.dnsPayload, dohUrl)
                        if (upstreamResp != null) modeLabel = "DoH"
                    }
                    if (upstreamResp == null) {
                        upstreamResp = forwardDnsUpstreamUdp(parsed.dnsPayload, upstreamDnsIp)
                        modeLabel = "UDP"
                    }
                    recordQuery(parsed.queryDomain, parsed.queryTypeLabel, blocked = false, upstream = modeLabel)
                    if (upstreamResp != null) {
                        val respPacket = DnsPacketHandler.wrapUdpDnsResponse(parsed, upstreamResp)
                        synchronized(writeLock) {
                            runCatching { output.write(respPacket) }
                        }
                    }
                }
            }
        }
    }

    private fun forwardDnsOverHttps(dnsQuery: ByteArray, url: String): ByteArray? {
        return runCatching {
            val body = dnsQuery.toRequestBody("application/dns-message".toMediaType())
            val req = Request.Builder()
                .url(url)
                .header("Accept", "application/dns-message")
                .header("User-Agent", "Veil-Android/${UpdateChecker.APP_VERSION}")
                .post(body)
                .build()
            dohClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val bytes = resp.body?.bytes() ?: return@use null
                if (bytes.size in 12..4096) bytes else null
            }
        }.getOrNull()
    }

    private fun forwardDnsUpstreamUdp(dnsQuery: ByteArray, upstreamIp: String): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            if (!protect(socket)) return null
            socket.soTimeout = 3_000
            val addr = InetAddress.getByName(upstreamIp)
            val outPacket = DatagramPacket(dnsQuery, dnsQuery.size, addr, 53)
            socket.send(outPacket)

            val respBuf = ByteArray(2048)
            val inPacket = DatagramPacket(respBuf, respBuf.size)
            socket.receive(inPacket)
            respBuf.copyOf(inPacket.length)
        } catch (_: Throwable) {
            null
        } finally {
            runCatching { socket?.close() }
        }
    }

    private fun recordQuery(domain: String, qType: String, blocked: Boolean, upstream: String) {
        val entry = DnsQueryLogEntry(
            timestampUtc = timeFmt.format(Instant.now()) + "Z",
            domain = domain,
            queryType = qType,
            blocked = blocked,
            upstream = upstream
        )
        synchronized(queryLogLock) {
            _recentQueries.value = (listOf(entry) + _recentQueries.value).take(100)
        }
    }

    private fun stopVpn() {
        running.set(false)
        _isRunning.value = false
        _isFullVpnRunning.value = false
        if (tproxyStarted) {
            tproxyStarted = false
            runCatching { TProxyService.TProxyStopService() }
        }
        fullVpnMode = false
        runCatching { tunInterface?.close() }
        tunInterface = null
        readerThread?.interrupt()
        readerThread = null
        forwardPool?.shutdownNow()
        forwardPool = null
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_monitor),
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification() = NotificationCompat.Builder(this, CHANNEL_ID)
        .setSmallIcon(R.drawable.ic_veil_shield)
        .setContentTitle(
            if (fullVpnMode) "Veil Built-in VPN Active" else "Veil DNS Shield Active"
        )
        .setContentText(
            if (fullVpnMode) "$fullVpnLocationLabel • Encrypted tunnel + Tracker Shield"
            else if (useDoh) "Encrypted DoH + IPv4/IPv6 tracker sinkhole"
            else "IPv4/IPv6 tracker sinkhole via $upstreamDnsIp"
        )
        .setOngoing(true)
        .setPriority(NotificationCompat.PRIORITY_LOW)
        .setContentIntent(
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
        )
        .build()

    /**
     * Pinned bootstrap IPs for well-known DoH endpoints so DoH upstream never depends on TUN DNS.
     */
    private class BootstrapDohDns : Dns {
        private val pinned = mapOf(
            "1.1.1.1" to listOf("1.1.1.1"),
            "cloudflare-dns.com" to listOf("1.1.1.1", "1.0.0.1"),
            "security.cloudflare-dns.com" to listOf("1.1.1.2", "1.0.0.2"),
            "dns.quad9.net" to listOf("9.9.9.9", "149.112.112.112"),
            "dns.adguard-dns.com" to listOf("94.140.14.14", "94.140.15.15"),
            "dns.mullvad.net" to listOf("194.242.2.2"),
            "adblock.dns.mullvad.net" to listOf("194.242.2.3")
        )

        override fun lookup(hostname: String): List<InetAddress> {
            val ips = pinned[hostname.lowercase()]
            if (ips != null) {
                return ips.map { InetAddress.getByName(it) }
            }
            return Dns.SYSTEM.lookup(hostname)
        }
    }

    companion object {
        const val ACTION_START = "dev.veil.android.vpn.START"
        const val ACTION_STOP = "dev.veil.android.vpn.STOP"
        const val ACTION_START_FULL_VPN = "dev.veil.android.vpn.START_FULL"
        const val ACTION_STOP_FULL_VPN = "dev.veil.android.vpn.STOP_FULL"
        const val EXTRA_UPSTREAM_DNS = "upstream_dns"
        const val EXTRA_USE_DOH = "use_doh"
        const val EXTRA_DOH_URL = "doh_url"
        const val EXTRA_BYPASS_APPS = "bypass_apps"
        const val EXTRA_SOCKS_PORT = "socks_port"
        const val EXTRA_LOCATION_LABEL = "location_label"
        const val DEFAULT_DOH_URL = "https://1.1.1.1/dns-query"

        private const val TUN_CLIENT_IPV4 = "10.215.173.1"
        private const val TUN_DNS_IPV4 = "10.215.173.2"
        private const val TUN_CLIENT_IPV6 = "fd66:7665:696c::1"
        private const val TUN_DNS_IPV6 = "fd66:7665:696c::2"
        private const val FULL_VPN_IPV4 = "198.18.0.1"
        private const val FULL_VPN_DNS_IPV4 = "198.18.0.2"
        private const val FULL_VPN_IPV6 = "fc00::1"
        private const val CHANNEL_ID = "veil_monitor_channel"
        private const val NOTIF_ID = 4202

        private val queryLogLock = Any()
        private val blockedCounter = AtomicLong(0L)
        private val externalTimeFmt = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneOffset.UTC)

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        private val _isFullVpnRunning = MutableStateFlow(false)
        val isFullVpnRunning: StateFlow<Boolean> = _isFullVpnRunning.asStateFlow()

        private val _blockedCount = MutableStateFlow(0L)
        val blockedCount: StateFlow<Long> = _blockedCount.asStateFlow()

        private val _lastBlockedDomain = MutableStateFlow("")
        val lastBlockedDomain: StateFlow<String> = _lastBlockedDomain.asStateFlow()

        private val _recentQueries = MutableStateFlow<List<DnsQueryLogEntry>>(emptyList())
        val recentQueries: StateFlow<List<DnsQueryLogEntry>> = _recentQueries.asStateFlow()

        fun recordExternalQuery(domain: String, blocked: Boolean, upstream: String) {
            if (blocked) {
                _blockedCount.value = blockedCounter.incrementAndGet()
                _lastBlockedDomain.value = domain
            }
            val entry = DnsQueryLogEntry(
                timestampUtc = externalTimeFmt.format(Instant.now()) + "Z",
                domain = domain,
                queryType = "VPN",
                blocked = blocked,
                upstream = upstream
            )
            synchronized(queryLogLock) {
                _recentQueries.value = (listOf(entry) + _recentQueries.value).take(100)
            }
        }

        fun clearQueryLog() {
            synchronized(queryLogLock) {
                _recentQueries.value = emptyList()
            }
        }
    }
}
