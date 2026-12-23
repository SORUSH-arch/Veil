package dev.veil.android.service

import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import dev.veil.android.VeilApplication
import dev.veil.android.core.ShieldState

/**
 * Android Quick Settings Tile showing glanceable Veil shield state & toggling 15-min Pause/Resume.
 */
class VeilQuickSettingsTile : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val controller = (application as? VeilApplication)?.controller ?: return
        val state = controller.uiState.value
        if (state.pausedRemainingSec > 0) {
            controller.resumeProtection()
        } else {
            controller.pauseProtection(15 * 60)
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val state = (application as? VeilApplication)?.controller?.uiState?.value
        if (state == null) {
            tile.state = Tile.STATE_INACTIVE
            tile.label = "Veil Shield"
            tile.updateTile()
            return
        }

        tile.state = when (state.shieldState) {
            ShieldState.PROTECTED -> Tile.STATE_ACTIVE
            ShieldState.PARTIAL, ShieldState.PAUSED -> Tile.STATE_INACTIVE
            ShieldState.OFFLINE, ShieldState.UNPROTECTED -> Tile.STATE_INACTIVE
        }
        tile.label = when (state.shieldState) {
            ShieldState.PROTECTED -> "Veil: Protected"
            ShieldState.PARTIAL -> "Veil: Partial"
            ShieldState.PAUSED -> "Veil: Paused"
            ShieldState.OFFLINE -> "Veil: Offline"
            ShieldState.UNPROTECTED -> "Veil: Ready"
        }
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
            val cc = state.exitInfo?.countryCode?.takeIf(String::isNotBlank) ?: "--"
            tile.subtitle = if (state.pausedRemainingSec > 0) {
                "Paused (${state.pausedRemainingSec / 60}m)"
            } else {
                "$cc • ${state.exitInfo?.ip ?: "Detecting"}"
            }
        }
        tile.updateTile()
    }
}
