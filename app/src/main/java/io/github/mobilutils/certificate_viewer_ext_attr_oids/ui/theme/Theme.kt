package io.github.mobilutils.certificate_viewer_ext_attr_oids.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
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
    secondary = Color(0xFF5B5F73),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFDFE1EB),
    onSecondaryContainer = Color(0xFF181C2E),
    tertiary = Color(0xFF7756D2),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFE8DEFF),
    onTertiaryContainer = Color(0xFF2D1365),
    error = Color(0xFFBA1A1A),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002),
    surface = Color(0xFFFDFBFF),
    onSurface = Color(0xFF1D1B20),
    surfaceVariant = Color(0xFFE7E0EC),
    onSurfaceVariant = Color(0xFF49454E),
    outline = Color(0xFF79747E),
    outlineVariant = Color(0xFFCAC4D0),
    inverseSurface = Color(0xFF322F36),
    inverseOnSurface = Color(0xFFF4EFF4),
    inversePrimary = Color(0xFFA8C7FA),
)

private val DarkColorScheme = darkColorScheme(
    primary = Color(0xFFA8C7FA),
    onPrimary = Color(0xFF05368A),
    primaryContainer = Color(0xFF051E45),
    onPrimaryContainer = Color(0xFFD3E3FD),
    secondary = Color(0xFFC3C6D0),
    onSecondary = Color(0xFF2D3143),
    secondaryContainer = Color(0xFF434759),
    onSecondaryContainer = Color(0xFFDFE1EB),
    tertiary = Color(0xFFCDB4FF),
    onTertiary = Color(0xFF4328A6),
    tertiaryContainer = Color(0xFF5B3DB9),
    onTertiaryContainer = Color(0xFFE8DEFF),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6),
    surface = Color(0xFF1D1B20),
    onSurface = Color(0xFFE6E1E5),
    surfaceVariant = Color(0xFF322F37),
    onSurfaceVariant = Color(0xFFCAC4D0),
    outline = Color(0xFF938F99),
    outlineVariant = Color(0xFF49454E),
    inverseSurface = Color(0xFFE6E1E5),
    inverseOnSurface = Color(0xFF322F36),
    inversePrimary = Color(0xFF1B73E8),
)

/**
 * Semantic status colors for certificate validity badges that remain legible alongside
 * both static and Material You dynamic color palettes.
 */
@Immutable
data class SemanticStatusColors(
    val validContainer: Color,
    val onValidContainer: Color,
    val warningContainer: Color,
    val onWarningContainer: Color,
)

private val LightSemanticColors = SemanticStatusColors(
    validContainer = Color(0xFFD4F5DC),
    onValidContainer = Color(0xFF0B4A1E),
    warningContainer = Color(0xFFFFECB3),
    onWarningContainer = Color(0xFF5C3D00),
)

private val DarkSemanticColors = SemanticStatusColors(
    validContainer = Color(0xFF144D26),
    onValidContainer = Color(0xFFB7F3C5),
    warningContainer = Color(0xFF5A3F00),
    onWarningContainer = Color(0xFFFFDF8E),
)

val LocalSemanticColors = staticCompositionLocalOf { LightSemanticColors }

/**
 * Material 3 theme for Certificate Viewer.
 *
 * Uses Material You dynamic color on Android 12+ (API 31+) when [dynamicColor] is true,
 * falling back cleanly to the static Material 3 color schemes on Android 9–11 (API 28–30).
 */
@Composable
fun CertificateViewerTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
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
            typography = Typography(),
            content = content,
        )
    }
}
