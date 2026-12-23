package dev.veil.android.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import dev.veil.android.core.ConfigStore
import java.io.File

/**
 * Starts VeilMonitorService on device boot when enabled in VeilConfig.
 */
class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_LOCKED_BOOT_COMPLETED) {
            return
        }
        val cfg = runCatching {
            ConfigStore(File(context.filesDir, "veil_config.json")).load()
        }.getOrNull() ?: return

        if (cfg.monitorOnBoot && cfg.monitorNotificationEnabled) {
            val svcIntent = Intent(context, VeilMonitorService::class.java).apply {
                this.action = VeilMonitorService.ACTION_START
            }
            runCatching { ContextCompat.startForegroundService(context, svcIntent) }
        }
    }
}
