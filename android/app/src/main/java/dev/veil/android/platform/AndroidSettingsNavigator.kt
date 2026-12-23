package dev.veil.android.platform

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings

/**
 * Deep-link shortcuts into Android system privacy/network screens for zero-root guidance.
 */
object AndroidSettingsNavigator {
    fun openDateTimeSettings(context: Context): Boolean = launch(
        context,
        Intent(Settings.ACTION_DATE_SETTINGS)
    )

    fun openVpnSettings(context: Context): Boolean = launch(
        context,
        Intent(Settings.ACTION_VPN_SETTINGS)
    )

    fun openPrivateDnsSettings(context: Context): Boolean {
        // Android opens Private DNS inside Network & Internet / Wireless settings.
        return launch(context, Intent(Settings.ACTION_WIRELESS_SETTINGS)) ||
            launch(context, Intent(Settings.ACTION_SETTINGS))
    }

    fun openLocationSettings(context: Context): Boolean = launch(
        context,
        Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)
    )

    fun openShizukuOrGuide(context: Context): Boolean {
        val shizukuLaunch = context.packageManager.getLaunchIntentForPackage("moe.shizuku.privileged.api")
        if (shizukuLaunch != null && launch(context, shizukuLaunch)) {
            return true
        }
        return launch(context, Intent(Intent.ACTION_VIEW, Uri.parse("https://shizuku.rikka.app/")))
    }

    fun openUrl(context: Context, url: String): Boolean {
        if (!url.startsWith("https://")) return false
        return launch(context, Intent(Intent.ACTION_VIEW, Uri.parse(url)))
    }

    private fun launch(context: Context, intent: Intent): Boolean {
        return runCatching {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
            true
        }.getOrDefault(false)
    }
}
