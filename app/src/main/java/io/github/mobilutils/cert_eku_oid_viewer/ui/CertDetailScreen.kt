package io.github.mobilutils.cert_eku_oid_viewer.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.mobilutils.cert_eku_oid_viewer.R
import io.github.mobilutils.cert_eku_oid_viewer.data.EnterpriseProfileManager
import io.github.mobilutils.cert_eku_oid_viewer.data.ProfileMode
import io.github.mobilutils.cert_eku_oid_viewer.viewmodel.CertViewModel
import io.github.mobilutils.cert_eku_oid_viewer.viewmodel.CertViewState

/**
 * Main screen for offline X.509 certificate inspection across KeyChain and AndroidCAStore.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CertDetailScreen(
    viewModel: CertViewModel,
    onLaunchKeyChainPicker: (KeyChainPickerHints) -> Unit,
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val profileState by viewModel.profileState.collectAsStateWithLifecycle()
    val caSheetVisible by viewModel.caSheetVisible.collectAsStateWithLifecycle()
    val caSheetState by viewModel.caSheetState.collectAsStateWithLifecycle()
    val infoMessage by viewModel.infoMessage.collectAsStateWithLifecycle()

    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val scrollBehavior = TopAppBarDefaults.pinnedScrollBehavior()

    val successState = state as? CertViewState.Success
    val chainKey = successState?.chain?.firstOrNull()?.let {
        "${it.source}:${it.alias.orEmpty()}:${it.sha256Fingerprint}"
    }.orEmpty()

    // Bundle-saveable list of expanded section IDs; preserved across chain switches & rotation,
    // and automatically reset to Identity-only when loading a different certificate chain.
    var expandedSections by rememberSaveable(chainKey) {
        mutableStateOf(listOf(SEC_IDENTITY))
    }

    val activeSections = remember(successState?.selectedCert) {
        val cert = successState?.selectedCert
        if (cert == null) {
            emptyList()
        } else {
            buildList {
                add(SEC_IDENTITY)
                add(SEC_VALIDITY)
                add(SEC_CRYPTO)
                if (cert.standardExtensions.isNotEmpty()) add(SEC_STD_EXT)
                if (cert.allExtensions.isNotEmpty()) add(SEC_ALL_EXT)
                add(SEC_RAW)
            }
        }
    }
    val allExpanded = activeSections.isNotEmpty() && activeSections.all { it in expandedSections }

    LaunchedEffect(infoMessage) {
        val msg = infoMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(message = msg, duration = SnackbarDuration.Long)
        viewModel.dismissInfoMessage()
    }

    val defaultHints = remember(profileState.managedConfig) {
        KeyChainPickerHints.fromManagedConfig(profileState.managedConfig)
    }

    Scaffold(
        modifier = Modifier.nestedScroll(scrollBehavior.nestedScrollConnection),
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = stringResource(R.string.app_name),
                            style = MaterialTheme.typography.titleLarge,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        if (profileState.mode == ProfileMode.WORK_PROFILE_CONTAINER ||
                            profileState.mode == ProfileMode.DEVICE_OWNER_MANAGED
                        ) {
                            val subLabel = if (profileState.mode == ProfileMode.WORK_PROFILE_CONTAINER) {
                                stringResource(R.string.profile_work_container)
                            } else {
                                stringResource(R.string.profile_device_owner)
                            }
                            Text(
                                text = subLabel,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                            )
                        }
                    }
                },
                navigationIcon = {
                    if (state is CertViewState.Success || state is CertViewState.Error) {
                        IconButton(onClick = { viewModel.clearToHome() }) {
                            Icon(
                                painter = painterResource(R.drawable.ic_close),
                                contentDescription = stringResource(R.string.action_clear_selection),
                            )
                        }
                    }
                },
                actions = {
                    if (state is CertViewState.Success) {
                        IconButton(
                            onClick = {
                                expandedSections = if (allExpanded) emptyList() else activeSections
                            },
                        ) {
                            Icon(
                                painter = painterResource(
                                    if (allExpanded) R.drawable.ic_unfold_less else R.drawable.ic_unfold_more
                                ),
                                contentDescription = stringResource(
                                    if (allExpanded) R.string.action_collapse_all else R.string.action_expand_all
                                ),
                            )
                        }
                        IconButton(onClick = { onLaunchKeyChainPicker(defaultHints) }) {
                            Icon(
                                painter = painterResource(R.drawable.ic_key),
                                contentDescription = stringResource(R.string.action_select_keychain_cert),
                            )
                        }
                        IconButton(onClick = { viewModel.openCaSheet() }) {
                            Icon(
                                painter = painterResource(R.drawable.ic_verified_user),
                                contentDescription = stringResource(R.string.action_browse_trusted_cas),
                            )
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    scrolledContainerColor = MaterialTheme.colorScheme.surfaceContainer,
                    titleContentColor = MaterialTheme.colorScheme.onSurface,
                    actionIconContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    navigationIconContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                ),
                scrollBehavior = scrollBehavior,
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            AnimatedContent(
                targetState = state,
                label = "CertificateStateTransition",
                modifier = Modifier.fillMaxSize(),
            ) { currentState ->
                when (currentState) {
                    is CertViewState.Idle -> IdleView(
                        profileState = profileState,
                        onSelectKeyChainCert = { hints -> onLaunchKeyChainPicker(hints) },
                        onFetchAliasDirect = { alias -> viewModel.loadCertificateByAlias(alias) },
                        onOpenCaSheet = { viewModel.openCaSheet() },
                        onSwitchProfile = { userHandle ->
                            EnterpriseProfileManager.switchToProfile(context, userHandle)
                        },
                    )

                    is CertViewState.Loading -> LoadingView()

                    is CertViewState.Error -> ErrorView(
                        message = currentState.message,
                        hasPreviousCert = currentState.previousSuccess != null,
                        onReturnToPrevious = { viewModel.restorePreviousSuccess() },
                        onSelectCertificate = { onLaunchKeyChainPicker(defaultHints) },
                        onOpenCaSheet = { viewModel.openCaSheet() },
                    )

                    is CertViewState.Success -> CertificateDetailView(
                        chain = currentState.chain,
                        selectedIndex = currentState.selectedIndex,
                        chainKey = chainKey,
                        expandedSections = expandedSections,
                        onToggleSection = { key ->
                            expandedSections = if (key in expandedSections) {
                                expandedSections - key
                            } else {
                                expandedSections + key
                            }
                        },
                        onSelectChainIndex = { viewModel.selectChainIndex(it) },
                        onCopy = { label, value ->
                            copyTextToClipboard(context, label, value, snackbarHostState, scope)
                        },
                    )
                }
            }
        }
    }

    if (caSheetVisible) {
        TrustedCaBottomSheet(
            sheetState = caSheetState,
            onDismiss = { viewModel.closeCaSheet() },
            onRefresh = { viewModel.refreshInstalledCas() },
            onSelectCa = { alias -> viewModel.selectTrustedCa(alias) },
        )
    }
}

@Composable
private fun LoadingView() {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        CircularProgressIndicator(modifier = Modifier.size(28.dp), strokeWidth = 3.dp)
        Spacer(modifier = Modifier.height(12.dp))
        Text(
            text = stringResource(R.string.loading_certificate),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun ErrorView(
    message: String,
    hasPreviousCert: Boolean,
    onReturnToPrevious: () -> Unit,
    onSelectCertificate: () -> Unit,
    onOpenCaSheet: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(10.dp, Alignment.CenterVertically),
    ) {
        Icon(
            painter = painterResource(R.drawable.ic_error),
            contentDescription = null,
            tint = MaterialTheme.colorScheme.error,
            modifier = Modifier.size(40.dp),
        )
        Text(
            text = stringResource(R.string.error_title),
            style = MaterialTheme.typography.headlineSmall,
        )
        Text(
            text = message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(modifier = Modifier.height(6.dp))
        Button(
            onClick = onSelectCertificate,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_key),
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(text = stringResource(R.string.action_select_keychain_cert))
        }
        if (hasPreviousCert) {
            FilledTonalButton(
                onClick = onReturnToPrevious,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(text = stringResource(R.string.action_return_previous_cert))
            }
        }
        OutlinedButton(
            onClick = onOpenCaSheet,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_verified_user),
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(text = stringResource(R.string.action_browse_trusted_cas))
        }
    }
}
