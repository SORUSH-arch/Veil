package dev.veil.android.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import dev.veil.android.core.DiagnosticStatus
import dev.veil.android.core.LayerHealthState
import dev.veil.android.core.ShieldState

object VeilColors {
    val Accent = Color(0xFF2563EB)
    val AccentDark = Color(0xFF60A5FA)

    val Protected = Color(0xFF10B981)
    val Partial = Color(0xFFF59E0B)
    val Paused = Color(0xFFD97706)
    val Offline = Color(0xFFEF4444)
    val Unprotected = Color(0xFF64748B)

    val DarkBg = Color(0xFF13171D)
    val DarkSurface = Color(0xFF1C222B)
    val DarkSurfaceAlt = Color(0xFF232B36)
    val DarkBorder = Color(0xFF303A47)
    val DarkText = Color(0xFFF1F5F9)
    val DarkMuted = Color(0xFF94A3B8)

    val LightBg = Color(0xFFF3F4F6)
    val LightSurface = Color(0xFFFFFFFF)
    val LightSurfaceAlt = Color(0xFFF8FAFC)
    val LightBorder = Color(0xFFD1D5DB)
    val LightText = Color(0xFF111827)
    val LightMuted = Color(0xFF4B5563)

    fun forShieldState(state: ShieldState): Color = when (state) {
        ShieldState.PROTECTED -> Protected
        ShieldState.PARTIAL -> Partial
        ShieldState.PAUSED -> Paused
        ShieldState.OFFLINE -> Offline
        ShieldState.UNPROTECTED -> Unprotected
    }

    fun forDiagnosticStatus(status: DiagnosticStatus): Color = when (status) {
        DiagnosticStatus.PASS -> Protected
        DiagnosticStatus.WARN -> Partial
        DiagnosticStatus.FAIL -> Offline
        DiagnosticStatus.INFO -> Accent
    }

    fun forLayerHealth(state: LayerHealthState): Color = when (state) {
        LayerHealthState.ACTIVE -> Protected
        LayerHealthState.DRIFTED -> Partial
        LayerHealthState.OFF -> Unprotected
        LayerHealthState.READ_ONLY -> Accent
    }
}

private val VeilDarkColors = darkColorScheme(
    primary = VeilColors.AccentDark,
    onPrimary = Color(0xFF0F172A),
    primaryContainer = Color(0xFF1E3A5F),
    onPrimaryContainer = Color(0xFFDBEAFE),
    secondary = VeilColors.Protected,
    background = VeilColors.DarkBg,
    onBackground = VeilColors.DarkText,
    surface = VeilColors.DarkSurface,
    onSurface = VeilColors.DarkText,
    surfaceVariant = VeilColors.DarkSurfaceAlt,
    onSurfaceVariant = VeilColors.DarkMuted,
    outline = VeilColors.DarkBorder,
    error = VeilColors.Offline
)

private val VeilLightColors = lightColorScheme(
    primary = VeilColors.Accent,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDBEAFE),
    onPrimaryContainer = Color(0xFF1E3A8A),
    secondary = VeilColors.Protected,
    background = VeilColors.LightBg,
    onBackground = VeilColors.LightText,
    surface = VeilColors.LightSurface,
    onSurface = VeilColors.LightText,
    surfaceVariant = VeilColors.LightSurfaceAlt,
    onSurfaceVariant = VeilColors.LightMuted,
    outline = VeilColors.LightBorder,
    error = VeilColors.Offline
)

@Composable
fun VeilTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> VeilDarkColors
        else -> VeilLightColors
    }
    MaterialTheme(
        colorScheme = colorScheme,
        content = content
    )
}
