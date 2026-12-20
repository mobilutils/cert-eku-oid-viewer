package io.github.mobilutils.certificate_viewer_ext_attr_oids.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

private val LightColorScheme = lightColorScheme(
    primary = Color(0xFF1B73E8),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD3E3FD),
    onPrimaryContainer = Color(0xFF041E49),
    secondary = Color(0xFF525866),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE2E5EC),
    onSecondaryContainer = Color(0xFF161B26),
    tertiary = Color(0xFF6B4FA8),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFEDE5FF),
    onTertiaryContainer = Color(0xFF28125E),
    error = Color(0xFFBA1A1A),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002),
    background = Color(0xFFFBFBFD),
    onBackground = Color(0xFF1A1C1E),
    surface = Color(0xFFFBFBFD),
    onSurface = Color(0xFF1A1C1E),
    surfaceVariant = Color(0xFFE2E4E9),
    onSurfaceVariant = Color(0xFF45484F),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF3F4F7),
    surfaceContainer = Color(0xFFECEEF2),
    surfaceContainerHigh = Color(0xFFE6E8ED),
    surfaceContainerHighest = Color(0xFFE0E2E8),
    outline = Color(0xFF74777F),
    outlineVariant = Color(0xFFD8DCE3),
    inverseSurface = Color(0xFF2E3135),
    inverseOnSurface = Color(0xFFF1F2F6),
    inversePrimary = Color(0xFFA8C7FA),
)

private val DarkColorScheme = darkColorScheme(
    primary = Color(0xFFA8C7FA),
    onPrimary = Color(0xFF05368A),
    primaryContainer = Color(0xFF082B59),
    onPrimaryContainer = Color(0xFFD3E3FD),
    secondary = Color(0xFFC3C6D0),
    onSecondary = Color(0xFF2D313E),
    secondaryContainer = Color(0xFF3E424F),
    onSecondaryContainer = Color(0xFFDFE2EC),
    tertiary = Color(0xFFD0BCFF),
    onTertiary = Color(0xFF3A1F78),
    tertiaryContainer = Color(0xFF4F348E),
    onTertiaryContainer = Color(0xFFEDE5FF),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6),
    background = Color(0xFF121417),
    onBackground = Color(0xFFE2E3E8),
    surface = Color(0xFF121417),
    onSurface = Color(0xFFE2E3E8),
    surfaceVariant = Color(0xFF41454D),
    onSurfaceVariant = Color(0xFFC2C6CF),
    surfaceContainerLowest = Color(0xFF0D0F12),
    surfaceContainerLow = Color(0xFF191C20),
    surfaceContainer = Color(0xFF1E2126),
    surfaceContainerHigh = Color(0xFF272B31),
    surfaceContainerHighest = Color(0xFF32363D),
    outline = Color(0xFF8C9099),
    outlineVariant = Color(0xFF373B42),
    inverseSurface = Color(0xFFE2E3E8),
    inverseOnSurface = Color(0xFF2E3135),
    inversePrimary = Color(0xFF1B73E8),
)

/**
 * Semantic status colors for certificate validity indicators and inline status text.
 */
@Immutable
data class SemanticStatusColors(
    val validText: Color,
    val validContainer: Color,
    val onValidContainer: Color,
    val warningText: Color,
    val warningContainer: Color,
    val onWarningContainer: Color,
)

private val LightSemanticColors = SemanticStatusColors(
    validText = Color(0xFF188038),
    validContainer = Color(0xFFE4F4E8),
    onValidContainer = Color(0xFF0D5B26),
    warningText = Color(0xFFB06000),
    warningContainer = Color(0xFFFFF0D1),
    onWarningContainer = Color(0xFF633B00),
)

private val DarkSemanticColors = SemanticStatusColors(
    validText = Color(0xFF81C995),
    validContainer = Color(0xFF103E20),
    onValidContainer = Color(0xFFB9F0C6),
    warningText = Color(0xFFF6C344),
    warningContainer = Color(0xFF4A3500),
    onWarningContainer = Color(0xFFFFE09C),
)

val LocalSemanticColors = staticCompositionLocalOf { LightSemanticColors }

/**
 * Material 3 theme for Certificate Viewer.
 *
 * Defaults to the fixed neutral slate + brand blue palette for consistent admin readability across
 * devices; optional Material You dynamic color remains guarded for Android 12+ (API 31+).
 */
@Composable
fun CertificateViewerTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit,
) {
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            val context = LocalContext.current
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> DarkColorScheme
        else -> LightColorScheme
    }

    val semanticColors = if (darkTheme) DarkSemanticColors else LightSemanticColors

    CompositionLocalProvider(LocalSemanticColors provides semanticColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = CompactTypography,
            content = content,
        )
    }
}
