package io.github.aeintkyipyarsoe.tellbait

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// The same colours as frontend/css/style.css
private val Light = lightColorScheme(
    primary = Color(0xFF1D4ED8), onPrimary = Color.White,
    primaryContainer = Color(0xFFDBEAFE), onPrimaryContainer = Color(0xFF1E3A8A),
    secondaryContainer = Color(0xFFEFF6FF), onSecondaryContainer = Color(0xFF1E3A8A),
    background = Color(0xFFF8FAFC), onBackground = Color(0xFF0F172A),
    surface = Color(0xFFF8FAFC), onSurface = Color(0xFF0F172A),
    surfaceContainer = Color.White, surfaceContainerHigh = Color.White,
    onSurfaceVariant = Color(0xFF475569), outline = Color(0xFF64748B), outlineVariant = Color(0xFFCBD5E1),
)
private val Dark = darkColorScheme(
    primary = Color(0xFF93C5FD), onPrimary = Color(0xFF0F172A),
    primaryContainer = Color(0xFF1E3A8A), onPrimaryContainer = Color(0xFFDBEAFE),
    secondaryContainer = Color(0xFF1E293B), onSecondaryContainer = Color(0xFFDBEAFE),
    background = Color(0xFF0F172A), onBackground = Color(0xFFF8FAFC),
    surface = Color(0xFF0F172A), onSurface = Color(0xFFF8FAFC),
    surfaceContainer = Color(0xFF1E293B), surfaceContainerHigh = Color(0xFF1E293B),
    onSurfaceVariant = Color(0xFFB6C2D2), outline = Color(0xFF94A3B8), outlineVariant = Color(0xFF475569),
)

@Composable
fun TellbaitTheme(content: @Composable () -> Unit) =
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) Dark else Light, content = content)

/** [strong] carries white text, [text] is readable on [soft]. */
data class TierColors(val strong: Color, val text: Color, val soft: Color)

@Composable
fun Tier.colors(): TierColors = if (isSystemInDarkTheme()) {
    when (this) {
        Tier.CRITICAL -> TierColors(Color(0xFFDC2626), Color(0xFFFCA5A5), Color(0xFF450A0A))
        Tier.HIGH -> TierColors(Color(0xFFC2410C), Color(0xFFFDBA74), Color(0xFF431407))
        Tier.MEDIUM -> TierColors(Color(0xFFB45309), Color(0xFFFCD34D), Color(0xFF451A03))
        Tier.LOW -> TierColors(Color(0xFF15803D), Color(0xFF86EFAC), Color(0xFF052E16))
    }
} else {
    when (this) {
        Tier.CRITICAL -> TierColors(Color(0xFFDC2626), Color(0xFFB91C1C), Color(0xFFFEF2F2))
        Tier.HIGH -> TierColors(Color(0xFFC2410C), Color(0xFFC2410C), Color(0xFFFFF7ED))
        Tier.MEDIUM -> TierColors(Color(0xFFB45309), Color(0xFFB45309), Color(0xFFFFFBEB))
        Tier.LOW -> TierColors(Color(0xFF15803D), Color(0xFF15803D), Color(0xFFF0FDF4))
    }
}

/** The colour of a single finding, by the points it adds (as in xai_generator.py). */
fun Finding.severity(): Tier = when {
    weight >= 25 -> Tier.CRITICAL
    weight >= 15 -> Tier.HIGH
    weight > 0 -> Tier.MEDIUM
    else -> Tier.LOW
}
