package io.github.mobilutils.certificate_viewer_ext_attr_oids.ui.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat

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
    surfaceVariant = Color(0xFF49454E),
    onSurfaceVariant = Color(0xFFCAC4D0),
    outline = Color(0xFF938F99),
    outlineVariant = Color(0xFF49454E),
    inverseSurface = Color(0xFFE6E1E5),
    inverseOnSurface = Color(0xFF322F36),
    inversePrimary = Color(0xFF1B73E8),
)

/**
 * Material 3 theme for the Certificate Viewer app.
 *
 * Automatically switches between light and dark themes based on system settings.
 */
@Composable
fun CertificateViewerTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme

    // Set status bar color
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as Activity).window
            WindowCompat.getInsetsController(window, view).isAppearanceLightStatusBars = !darkTheme
          }
      }

    MaterialTheme(
        colorScheme = colorScheme,
        typography = androidx.compose.material3.Typography(),
        content = content
     )
}
