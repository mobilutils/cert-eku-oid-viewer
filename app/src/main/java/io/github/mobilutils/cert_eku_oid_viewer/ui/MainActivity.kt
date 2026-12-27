package io.github.mobilutils.cert_eku_oid_viewer.ui

import android.annotation.SuppressLint
import android.app.Activity
import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Bundle
import android.security.KeyChain
import android.security.keystore.KeyProperties
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.mobilutils.cert_eku_oid_viewer.data.ManagedAppConfig
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.CertificateViewerTheme
import io.github.mobilutils.cert_eku_oid_viewer.viewmodel.CertViewModel

/**
 * Optional query parameters forwarded to [KeyChain.choosePrivateKeyAlias] to match corporate
 * MDM `DeviceAdminReceiver.onChoosePrivateKeyAlias` selection rules.
 */
data class KeyChainPickerHints(
    val aliasHint: String? = null,
    val host: String? = null,
    val port: Int = -1,
    val filterRsa: Boolean = false,
    val filterEc: Boolean = false,
) {
    companion object {
        fun fromManagedConfig(config: ManagedAppConfig): KeyChainPickerHints =
            KeyChainPickerHints(
                host = config.defaultHost,
                port = config.defaultPort,
            )
    }
}

/**
 * Main entry point for Certificate Viewer.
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

@Composable
fun CertificateViewerApp() {
    val context = LocalContext.current
    val app = context.applicationContext as Application
    val viewModel: CertViewModel = viewModel(factory = CertViewModel.Factory(app))
    val lifecycleOwner = LocalLifecycleOwner.current

    // Refresh enterprise profile state & MDM managed configurations on resume
    DisposableEffect(lifecycleOwner, viewModel) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                viewModel.refreshProfileState()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    // Dynamically react to EMM/MDM Managed App Configuration updates while running
    DisposableEffect(context, viewModel) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                if (intent?.action == Intent.ACTION_APPLICATION_RESTRICTIONS_CHANGED) {
                    viewModel.refreshProfileState()
                }
            }
        }
        val filter = IntentFilter(Intent.ACTION_APPLICATION_RESTRICTIONS_CHANGED)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            context.registerReceiver(receiver, filter)
        }
        onDispose {
            runCatching { context.unregisterReceiver(receiver) }
        }
    }

    val launchKeyChainPicker: (KeyChainPickerHints) -> Unit = { hints ->
        val activity = context.findActivity()
        if (activity != null) {
            launchKeyChainChooser(
                activity = activity,
                hints = hints,
                onAliasSelected = { selectedAlias -> viewModel.onKeyChainAliasResult(selectedAlias) },
            )
        }
    }

    CertDetailScreen(
        viewModel = viewModel,
        onLaunchKeyChainPicker = launchKeyChainPicker,
    )
}

// Lint's @StringDef check does not trace KeyProperties constants through local Array variables.
@SuppressLint("WrongConstant")
private fun launchKeyChainChooser(
    activity: Activity,
    hints: KeyChainPickerHints,
    onAliasSelected: (String?) -> Unit,
) {
    val keyTypes: Array<String>? = when {
        hints.filterRsa && hints.filterEc -> arrayOf(
            KeyProperties.KEY_ALGORITHM_RSA,
            KeyProperties.KEY_ALGORITHM_EC,
        )
        hints.filterRsa -> arrayOf(KeyProperties.KEY_ALGORITHM_RSA)
        hints.filterEc -> arrayOf(KeyProperties.KEY_ALGORITHM_EC)
        else -> null
    }
    KeyChain.choosePrivateKeyAlias(
        activity,
        onAliasSelected,
        keyTypes,
        null,
        hints.host?.trim()?.takeIf { it.isNotEmpty() },
        if (hints.port in 1..65535) hints.port else -1,
        hints.aliasHint?.trim()?.takeIf { it.isNotEmpty() },
    )
}

internal tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}
