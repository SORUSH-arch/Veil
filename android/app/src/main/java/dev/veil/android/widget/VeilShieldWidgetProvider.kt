package dev.veil.android.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.widget.RemoteViews
import dev.veil.android.MainActivity
import dev.veil.android.R
import dev.veil.android.VeilApplication
import dev.veil.android.core.ShieldState
import dev.veil.android.state.VeilUiState

/**
 * Home Screen glanceable widget showing live Veil shield state, exit IP/country,
 * timezone parity, and one-tap Sync/Refresh.
 */
class VeilShieldWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray
    ) {
        val state = (context.applicationContext as? VeilApplication)?.controller?.uiState?.value
        for (id in appWidgetIds) {
            appWidgetManager.updateAppWidget(id, buildRemoteViews(context, state))
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        if (intent.action == ACTION_WIDGET_REFRESH) {
            (context.applicationContext as? VeilApplication)?.controller?.refreshExit(force = true)
        }
    }

    companion object {
        const val ACTION_WIDGET_REFRESH = "dev.veil.android.widget.REFRESH"

        fun updateAllWidgets(context: Context, state: VeilUiState) {
            runCatching {
                val mgr = AppWidgetManager.getInstance(context)
                val ids = mgr.getAppWidgetIds(ComponentName(context, VeilShieldWidgetProvider::class.java))
                if (ids.isEmpty()) return
                val views = buildRemoteViews(context, state)
                for (id in ids) {
                    mgr.updateAppWidget(id, views)
                }
            }
        }

        private fun buildRemoteViews(context: Context, state: VeilUiState?): RemoteViews {
            val views = RemoteViews(context.packageName, R.layout.widget_veil_shield)

            val (titleText, titleColor) = when {
                state?.builtInVpnActive == true ->
                    "Veil VPN • ${state.vpnStatus.locationName.ifBlank { "Connected" }}" to Color.parseColor("#10B981")
                state?.shieldState == ShieldState.PROTECTED -> "Veil • Protected" to Color.parseColor("#10B981")
                state?.shieldState == ShieldState.PARTIAL -> "Veil • Partial / Alert" to Color.parseColor("#F59E0B")
                state?.shieldState == ShieldState.PAUSED -> "Veil • Paused" to Color.parseColor("#D97706")
                state?.shieldState == ShieldState.OFFLINE -> "Veil • Offline" to Color.parseColor("#EF4444")
                else -> "Veil • Ready" to Color.parseColor("#94A3B8")
            }

            val exitText = state?.exitInfo?.let { info ->
                "${info.countryCode.ifBlank { "--" }} • ${info.ip}"
            } ?: "-- • Tap Sync to probe"

            val tzText = if (state?.exitInfo != null) {
                if (state.timezoneMatches) "TZ OK (${state.activeOsTz})"
                else "TZ Mismatch: ${state.activeOsTz} ≠ ${state.exitInfo.ianaTz}"
            } else {
                "OS TZ: ${state?.activeOsTz ?: "Unknown"}"
            }

            views.setTextViewText(R.id.widget_title, titleText)
            views.setTextColor(R.id.widget_title, titleColor)
            views.setTextViewText(R.id.widget_exit, exitText)
            views.setTextViewText(R.id.widget_tz, tzText)

            val openIntent = PendingIntent.getActivity(
                context,
                5001,
                Intent(context, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                },
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            views.setOnClickPendingIntent(R.id.widget_root, openIntent)

            val refreshIntent = PendingIntent.getBroadcast(
                context,
                5002,
                Intent(context, VeilShieldWidgetProvider::class.java).apply {
                    action = ACTION_WIDGET_REFRESH
                },
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            views.setOnClickPendingIntent(R.id.widget_refresh_btn, refreshIntent)

            return views
        }
    }
}
