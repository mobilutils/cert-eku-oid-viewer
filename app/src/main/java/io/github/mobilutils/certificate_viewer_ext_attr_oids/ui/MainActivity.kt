package io.github.mobilutils.certificate_viewer_ext_attr_oids.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.mobilutils.certificate_viewer_ext_attr_oids.ui.theme.CertificateViewerTheme
import io.github.mobilutils.certificate_viewer_ext_attr_oids.viewmodel.CertViewModel

/**
 * Main activity for the Certificate Viewer app.
 *
 * Sets up the Material 3 theme and hosts the certificate detail screen.
 * No navigation — single screen app as specified.
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        setContent {
            CertificateViewerTheme {
                CertificateViewerApp()
              }
          }
      }
}

/**
 * Root composable for the app.
 *
 * Creates the CertViewModel and hosts the CertDetailScreen.
 */
@Composable
fun CertificateViewerApp() {
    val context = androidx.compose.ui.platform.LocalContext.current
    val app = context.applicationContext as android.app.Application
    val viewModel: CertViewModel = viewModel(
        factory = CertViewModel.Factory(app)
    )

    val activity = context as? android.app.Activity
    CertDetailScreen(
        viewModel = viewModel,
        onNavigateBack = { activity?.finish() }
    )
}
