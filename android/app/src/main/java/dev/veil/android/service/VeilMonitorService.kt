package dev.veil.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import dev.veil.android.MainActivity
import dev.veil.android.R
import dev.veil.android.VeilApplication
import dev.veil.android.core.ShieldState
import dev.veil.android.state.VeilUiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

/**
 * Persistent foreground monitor service mirroring Veil's Desktop System Tray:
 * displays live shield state, exit IP/country, TZ parity, one-tap actions, and high-priority
 * transition alerts when the VPN drops, exit country changes, or timezone drifts.
 */
class VeilMonitorService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannels(this)
        val controller = (application as? VeilApplication)?.controller
        startForeground(NOTIF_ID, buildNotification(controller?.uiState?.value))

        if (controller != null) {
            scope.launch {
                controller.uiState.collectLatest { state ->
                    val nm = getSystemService(NotificationManager::class.java)
                    nm.notify(NOTIF_ID, buildNotification(state))
                }
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val controller = (application as? VeilApplication)?.controller
        when (intent?.action) {
            ACTION_STOP -> {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_REFRESH -> controller?.refreshExit(force = true)
            ACTION_PAUSE -> controller?.pauseProtection(15 * 60)
            ACTION_RESUME -> controller?.resumeProtection()
            ACTION_SYNC_TZ -> controller?.syncTimezoneToExit()
            else -> controller?.ensureMonitoringStarted()
        }
        return START_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun buildNotification(state: VeilUiState?): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val title = when (state?.shieldState) {
            ShieldState.PROTECTED -> "Veil • Protected"
            ShieldState.PARTIAL -> "Veil • Partial / Mismatch"
            ShieldState.PAUSED -> "Veil • Paused (${(state.pausedRemainingSec + 59) / 60}m left)"
            ShieldState.OFFLINE -> "Veil • Offline / Rate-Limited"
            else -> "Veil • Monitoring"
        }

        val exit = state?.exitInfo
        val body = if (exit != null) {
            val tzMatch = if (state.timezoneMatches) "TZ OK" else "TZ Mismatch (${exit.ianaTz})"
            "${exit.countryCode} • ${exit.ip} • $tzMatch"
        } else {
            state?.shieldSubtitle ?: "Probing exit IP and privacy layers..."
        }

        val builder = NotificationCompat.Builder(this, CHANNEL_MONITOR)
            .setSmallIcon(R.drawable.ic_veil_shield)
            .setContentTitle(title)
            .setContentText(body)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openIntent)
            .addAction(
                0,
                "Refresh",
                servicePendingIntent(ACTION_REFRESH, 101)
            )

        if (state != null && state.pausedRemainingSec > 0) {
            builder.addAction(0, "Resume", servicePendingIntent(ACTION_RESUME, 102))
        } else {
            builder.addAction(0, "Pause 15m", servicePendingIntent(ACTION_PAUSE, 103))
        }

        if (state != null && !state.timezoneMatches && state.capabilities.canAutoSyncTimezone) {
            builder.addAction(0, "Sync TZ", servicePendingIntent(ACTION_SYNC_TZ, 104))
        }

        return builder.build()
    }

    private fun servicePendingIntent(action: String, reqCode: Int): PendingIntent {
        val intent = Intent(this, VeilMonitorService::class.java).apply { this.action = action }
        return PendingIntent.getService(
            this,
            reqCode,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    companion object {
        const val ACTION_START = "dev.veil.android.monitor.START"
        const val ACTION_STOP = "dev.veil.android.monitor.STOP"
        const val ACTION_REFRESH = "dev.veil.android.monitor.REFRESH"
        const val ACTION_PAUSE = "dev.veil.android.monitor.PAUSE"
        const val ACTION_RESUME = "dev.veil.android.monitor.RESUME"
        const val ACTION_SYNC_TZ = "dev.veil.android.monitor.SYNC_TZ"
        private const val CHANNEL_MONITOR = "veil_monitor_channel"
        private const val CHANNEL_ALERTS = "veil_alerts_channel"
        private const val NOTIF_ID = 4201

        const val ALERT_ID_VPN_DROP = 4301
        const val ALERT_ID_COUNTRY_CHANGE = 4302
        const val ALERT_ID_TZ_DRIFT = 4303

        fun ensureChannels(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val nm = context.getSystemService(NotificationManager::class.java) ?: return
                nm.createNotificationChannel(
                    NotificationChannel(
                        CHANNEL_MONITOR,
                        context.getString(R.string.notif_channel_monitor),
                        NotificationManager.IMPORTANCE_LOW
                    ).apply {
                        setShowBadge(false)
                    }
                )
                nm.createNotificationChannel(
                    NotificationChannel(
                        CHANNEL_ALERTS,
                        context.getString(R.string.notif_channel_alerts),
                        NotificationManager.IMPORTANCE_HIGH
                    )
                )
            }
        }

        fun postPrivacyAlert(context: Context, alertId: Int, title: String, body: String) {
            runCatching {
                ensureChannels(context)
                val openIntent = PendingIntent.getActivity(
                    context,
                    alertId,
                    Intent(context, MainActivity::class.java).apply {
                        flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                    },
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                )
                val notif = NotificationCompat.Builder(context, CHANNEL_ALERTS)
                    .setSmallIcon(R.drawable.ic_veil_shield)
                    .setContentTitle(title)
                    .setContentText(body)
                    .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                    .setAutoCancel(true)
                    .setPriority(NotificationCompat.PRIORITY_HIGH)
                    .setContentIntent(openIntent)
                    .build()
                val nm = context.getSystemService(NotificationManager::class.java)
                nm?.notify(alertId, notif)
            }
        }
    }
}
