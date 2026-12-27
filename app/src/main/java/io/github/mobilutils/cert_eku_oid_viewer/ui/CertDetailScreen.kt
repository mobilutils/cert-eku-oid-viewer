package io.github.mobilutils.cert_eku_oid_viewer.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import androidx.annotation.DrawableRes
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.DisableSelection
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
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
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.mobilutils.cert_eku_oid_viewer.R
import io.github.mobilutils.cert_eku_oid_viewer.data.EnterpriseProfileManager
import io.github.mobilutils.cert_eku_oid_viewer.data.EnterpriseProfileState
import io.github.mobilutils.cert_eku_oid_viewer.data.ProfileMode
import io.github.mobilutils.cert_eku_oid_viewer.model.AlternativeNameEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.CertificateSource
import io.github.mobilutils.cert_eku_oid_viewer.model.ChainRole
import io.github.mobilutils.cert_eku_oid_viewer.model.ExtensionEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.ParsedCertificate
import io.github.mobilutils.cert_eku_oid_viewer.model.RdnAttribute
import io.github.mobilutils.cert_eku_oid_viewer.model.StandardExtensionEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.ValidityStatus
import io.github.mobilutils.cert_eku_oid_viewer.parser.CertParser
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.LocalSemanticColors
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.MonoBody
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.MonoMicro
import io.github.mobilutils.cert_eku_oid_viewer.viewmodel.CertViewModel
import io.github.mobilutils.cert_eku_oid_viewer.viewmodel.CertViewState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import kotlin.math.abs

private const val SEC_IDENTITY = "identity"
private const val SEC_VALIDITY = "validity"
private const val SEC_CRYPTO = "crypto"
private const val SEC_STD_EXT = "std_ext"
private const val SEC_ALL_EXT = "all_ext"
private const val SEC_RAW = "raw"

private const val PEN_FILTER_TOKEN = "PEN #"

private val UTC_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC)

private val LOCAL_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm z")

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
        KeyChainPickerHints(
            host = profileState.managedConfig.defaultHost,
            port = profileState.managedConfig.defaultPort,
        )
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

// ── Home / Idle View ──────────────────────────────────────────────────────

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun IdleView(
    profileState: EnterpriseProfileState,
    onSelectKeyChainCert: (KeyChainPickerHints) -> Unit,
    onFetchAliasDirect: (String) -> Unit,
    onOpenCaSheet: () -> Unit,
    onSwitchProfile: (android.os.UserHandle) -> Unit,
) {
    var showAdvanced by rememberSaveable { mutableStateOf(false) }
    var aliasInput by rememberSaveable { mutableStateOf("") }
    var hostInput by rememberSaveable(profileState.managedConfig.defaultHost) {
        mutableStateOf(profileState.managedConfig.defaultHost.orEmpty())
    }
    var portInput by rememberSaveable(profileState.managedConfig.defaultPort) {
        mutableStateOf(
            profileState.managedConfig.defaultPort.takeIf { it in 1..65535 }?.toString().orEmpty()
        )
    }
    var filterRsa by rememberSaveable { mutableStateOf(false) }
    var filterEc by rememberSaveable { mutableStateOf(false) }

    val defaultHints = KeyChainPickerHints(
        host = profileState.managedConfig.defaultHost,
        port = profileState.managedConfig.defaultPort,
    )

    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
    Column(
        modifier = Modifier
            .widthIn(max = 720.dp)
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        ProfileContextBanner(
            profileState = profileState,
            onSwitchProfile = onSwitchProfile,
        )

        Spacer(modifier = Modifier.height(2.dp))

        Icon(
            painter = painterResource(R.drawable.ic_shield),
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(40.dp),
        )

        Text(
            text = stringResource(R.string.home_subtitle),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(
                onClick = { onSelectKeyChainCert(defaultHints) },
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

            FilledTonalButton(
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

        if (profileState.managedConfig.preconfiguredAliases.isNotEmpty()) {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    MicroLabel(text = stringResource(R.string.home_mdm_aliases_header))
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        profileState.managedConfig.preconfiguredAliases.forEach { alias ->
                            AssistChip(
                                onClick = { onFetchAliasDirect(alias) },
                                label = { Text(alias, style = MonoBody) },
                                leadingIcon = {
                                    Icon(
                                        painter = painterResource(R.drawable.ic_key),
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp),
                                    )
                                },
                            )
                        }
                    }
                }
            }
        }

        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            modifier = Modifier
                .fillMaxWidth()
                .animateContentSize(animationSpec = tween(250)),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showAdvanced = !showAdvanced }
                        .padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_tune),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        text = stringResource(R.string.home_advanced_options),
                        style = MaterialTheme.typography.titleSmall,
                        modifier = Modifier.weight(1f),
                    )
                    val rotation by animateFloatAsState(
                        targetValue = if (showAdvanced) 180f else 0f,
                        label = "AdvancedChevron",
                    )
                    Icon(
                        painter = painterResource(R.drawable.ic_expand_more),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier
                            .size(18.dp)
                            .rotate(rotation),
                    )
                }

                AnimatedVisibility(visible = showAdvanced) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 12.dp, end = 12.dp, bottom = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedTextField(
                            value = aliasInput,
                            onValueChange = { aliasInput = it },
                            label = { Text(stringResource(R.string.home_alias_input_label)) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedTextField(
                                value = hostInput,
                                onValueChange = { hostInput = it },
                                label = { Text(stringResource(R.string.home_host_input_label)) },
                                singleLine = true,
                                modifier = Modifier.weight(2f),
                            )
                            OutlinedTextField(
                                value = portInput,
                                onValueChange = { input ->
                                    if (input.all(Char::isDigit) && input.length <= 5) {
                                        portInput = input
                                    }
                                },
                                label = { Text(stringResource(R.string.home_port_input_label)) },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                modifier = Modifier.weight(1f),
                            )
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(
                                selected = filterRsa,
                                onClick = { filterRsa = !filterRsa },
                                label = { Text("RSA") },
                            )
                            FilterChip(
                                selected = filterEc,
                                onClick = { filterEc = !filterEc },
                                label = { Text("EC") },
                            )
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = { onFetchAliasDirect(aliasInput) },
                                enabled = aliasInput.isNotBlank(),
                                modifier = Modifier.weight(1f),
                            ) {
                                Text(
                                    text = stringResource(R.string.home_fetch_alias_direct),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            FilledTonalButton(
                                onClick = {
                                    onSelectKeyChainCert(
                                        KeyChainPickerHints(
                                            aliasHint = aliasInput.takeIf { it.isNotBlank() },
                                            host = hostInput.takeIf { it.isNotBlank() },
                                            port = portInput.toIntOrNull() ?: -1,
                                            filterRsa = filterRsa,
                                            filterEc = filterEc,
                                        )
                                    )
                                },
                                modifier = Modifier.weight(1f),
                            ) {
                                Text(
                                    text = stringResource(R.string.home_open_picker_with_hints),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }
        }

        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            shape = RoundedCornerShape(8.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = stringResource(R.string.home_container_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(10.dp),
            )
        }
    }
    }
}

@Composable
private fun ProfileContextBanner(
    profileState: EnterpriseProfileState,
    onSwitchProfile: (android.os.UserHandle) -> Unit,
) {
    val isNeutral = profileState.mode == ProfileMode.PERSONAL_WITH_WORK_PROFILE ||
        profileState.mode == ProfileMode.UNENROLLED

    val (label, iconRes, containerColor, contentColor) = when (profileState.mode) {
        ProfileMode.WORK_PROFILE_CONTAINER -> Quad(
            stringResource(R.string.profile_work_container),
            R.drawable.ic_work,
            MaterialTheme.colorScheme.tertiaryContainer,
            MaterialTheme.colorScheme.onTertiaryContainer,
        )
        ProfileMode.DEVICE_OWNER_MANAGED -> Quad(
            stringResource(R.string.profile_device_owner),
            R.drawable.ic_work,
            MaterialTheme.colorScheme.secondaryContainer,
            MaterialTheme.colorScheme.onSecondaryContainer,
        )
        ProfileMode.PERSONAL_WITH_WORK_PROFILE, ProfileMode.UNENROLLED -> Quad(
            stringResource(R.string.profile_personal),
            R.drawable.ic_person,
            MaterialTheme.colorScheme.surfaceContainerLow,
            MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }

    Surface(
        color = containerColor,
        shape = RoundedCornerShape(10.dp),
        border = if (isNeutral) BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant) else null,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(
                    painter = painterResource(iconRes),
                    contentDescription = null,
                    tint = contentColor,
                    modifier = Modifier.size(18.dp),
                )
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Medium,
                    color = contentColor,
                    modifier = Modifier.weight(1f),
                )
                profileState.switchableProfiles.firstOrNull()?.let { target ->
                    AssistChip(
                        onClick = { onSwitchProfile(target.userHandle) },
                        label = {
                            Text(
                                text = target.label.ifBlank { stringResource(R.string.profile_switch_fallback) },
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        leadingIcon = {
                            Icon(
                                painter = painterResource(R.drawable.ic_swap_horiz),
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                        },
                    )
                }
            }

            if (profileState.mode == ProfileMode.PERSONAL_WITH_WORK_PROFILE &&
                profileState.switchableProfiles.isEmpty()
            ) {
                Text(
                    text = stringResource(R.string.profile_work_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = contentColor,
                )
            }

            if (profileState.disallowConfigCredentials) {
                Text(
                    text = stringResource(R.string.profile_disallow_credentials_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = contentColor,
                )
            }
        }
    }
}

private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

// ── Loading & Error Views ─────────────────────────────────────────────────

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

// ── Certificate Detail View ───────────────────────────────────────────────

private data class SearchableFieldRow(
    val label: String,
    val value: String,
    val mono: Boolean = true,
    val valueColor: Color = Color.Unspecified,
    val copyLabel: String? = null,
) {
    fun matches(query: String): Boolean =
        query.isEmpty() ||
            label.contains(query, ignoreCase = true) ||
            value.contains(query, ignoreCase = true)
}

@Composable
private fun CertificateDetailView(
    chain: List<ParsedCertificate>,
    selectedIndex: Int,
    chainKey: String,
    expandedSections: List<String>,
    onToggleSection: (String) -> Unit,
    onSelectChainIndex: (Int) -> Unit,
    onCopy: (label: String, value: String) -> Unit,
) {
    val parsed = chain[selectedIndex.coerceIn(chain.indices)]
    val parentCert = chain.getOrNull(selectedIndex + 1)
    val chainLinkMatch = remember(parsed, parentCert) {
        if (parentCert != null) CertParser.isChainLinkMatched(parsed, parentCert) else null
    }

    var searchQuery by rememberSaveable(chainKey) { mutableStateOf("") }
    val trimmedQuery = searchQuery.trim()
    val isPenFilterActive = trimmedQuery.equals(PEN_FILTER_TOKEN, ignoreCase = true)

    var collapsedDuringSearch by remember(trimmedQuery) { mutableStateOf(emptyList<String>()) }

    fun isSectionExpanded(key: String): Boolean =
        if (trimmedQuery.isNotEmpty()) key !in collapsedDuringSearch else key in expandedSections

    fun handleSectionToggle(key: String) {
        if (trimmedQuery.isNotEmpty()) {
            collapsedDuringSearch = if (key in collapsedDuringSearch) {
                collapsedDuringSearch - key
            } else {
                collapsedDuringSearch + key
            }
        } else {
            onToggleSection(key)
        }
    }

    // ── Global search filtering across Identity, Validity, Crypto, Standard & All Extensions ──
    val filteredSubjectAttrs = remember(parsed.subjectAttributes, trimmedQuery) {
        if (trimmedQuery.isEmpty()) parsed.subjectAttributes
        else parsed.subjectAttributes.filter { attr ->
            attr.oid.contains(trimmedQuery, ignoreCase = true) ||
                attr.label.contains(trimmedQuery, ignoreCase = true) ||
                (attr.shortName?.contains(trimmedQuery, ignoreCase = true) == true) ||
                attr.value.contains(trimmedQuery, ignoreCase = true) ||
                penSearchTag(attr.isPrivateEnterprise, attr.enterprisePen).contains(trimmedQuery, ignoreCase = true)
        }
    }

    val filteredIssuerAttrs = remember(parsed.issuerAttributes, trimmedQuery) {
        if (trimmedQuery.isEmpty()) parsed.issuerAttributes
        else parsed.issuerAttributes.filter { attr ->
            attr.oid.contains(trimmedQuery, ignoreCase = true) ||
                attr.label.contains(trimmedQuery, ignoreCase = true) ||
                (attr.shortName?.contains(trimmedQuery, ignoreCase = true) == true) ||
                attr.value.contains(trimmedQuery, ignoreCase = true) ||
                penSearchTag(attr.isPrivateEnterprise, attr.enterprisePen).contains(trimmedQuery, ignoreCase = true)
        }
    }

    val filteredSans = remember(parsed.subjectAlternativeNames, trimmedQuery) {
        if (trimmedQuery.isEmpty()) parsed.subjectAlternativeNames
        else parsed.subjectAlternativeNames.filter { san ->
            san.typeLabel.contains(trimmedQuery, ignoreCase = true) ||
                san.value.contains(trimmedQuery, ignoreCase = true) ||
                (san.oid?.contains(trimmedQuery, ignoreCase = true) == true) ||
                (san.oidLabel?.contains(trimmedQuery, ignoreCase = true) == true) ||
                penSearchTag(san.isPrivateEnterprise, san.enterprisePen).contains(trimmedQuery, ignoreCase = true)
        }
    }

    val filteredIans = remember(parsed.issuerAlternativeNames, trimmedQuery) {
        if (trimmedQuery.isEmpty()) parsed.issuerAlternativeNames
        else parsed.issuerAlternativeNames.filter { ian ->
            ian.typeLabel.contains(trimmedQuery, ignoreCase = true) ||
                ian.value.contains(trimmedQuery, ignoreCase = true) ||
                (ian.oid?.contains(trimmedQuery, ignoreCase = true) == true) ||
                (ian.oidLabel?.contains(trimmedQuery, ignoreCase = true) == true) ||
                penSearchTag(ian.isPrivateEnterprise, ian.enterprisePen).contains(trimmedQuery, ignoreCase = true)
        }
    }

    val matchSubjectDn = trimmedQuery.isEmpty() ||
        "Subject DN (RFC 2253)".contains(trimmedQuery, ignoreCase = true) ||
        parsed.subject.contains(trimmedQuery, ignoreCase = true)
    val matchIssuerDn = trimmedQuery.isEmpty() ||
        "Issuer DN".contains(trimmedQuery, ignoreCase = true) ||
        parsed.issuer.contains(trimmedQuery, ignoreCase = true)
    val matchSerialHex = trimmedQuery.isEmpty() ||
        "Serial Number (Hex)".contains(trimmedQuery, ignoreCase = true) ||
        parsed.serialNumberHex.contains(trimmedQuery, ignoreCase = true)
    val matchSerialDec = trimmedQuery.isEmpty() ||
        "Serial Number (Decimal)".contains(trimmedQuery, ignoreCase = true) ||
        parsed.serialNumberDecimal.contains(trimmedQuery, ignoreCase = true)

    val showIdentity = trimmedQuery.isEmpty() ||
        filteredSubjectAttrs.isNotEmpty() ||
        filteredIssuerAttrs.isNotEmpty() ||
        filteredSans.isNotEmpty() ||
        filteredIans.isNotEmpty() ||
        matchSubjectDn ||
        matchIssuerDn ||
        matchSerialHex ||
        matchSerialDec

    val semantic = LocalSemanticColors.current
    val chainLinkText = chainLinkMatch?.let { matched ->
        stringResource(if (matched) R.string.chain_link_verified else R.string.chain_link_mismatch)
    }
    val (remainingText, remainingColor) = when (parsed.validityStatus) {
        ValidityStatus.VALID -> {
            val days = parsed.daysUntilExpiry.toInt()
            pluralStringResource(R.plurals.validity_days_remaining, days, days) to semantic.validText
        }
        ValidityStatus.EXPIRING_SOON -> {
            val days = parsed.daysUntilExpiry.toInt()
            val text = if (days == 0) {
                stringResource(R.string.validity_expires_today)
            } else {
                pluralStringResource(R.plurals.validity_expires_in_days, days, days)
            }
            text to semantic.warningText
        }
        ValidityStatus.EXPIRED -> {
            val days = abs(parsed.daysUntilExpiry).toInt()
            val text = if (days == 0) {
                stringResource(R.string.validity_expired_today)
            } else {
                pluralStringResource(R.plurals.validity_expired_days_ago, days, days)
            }
            text to MaterialTheme.colorScheme.error
        }
        ValidityStatus.NOT_YET_VALID -> {
            val days = parsed.daysUntilValid.toInt()
            pluralStringResource(R.plurals.validity_valid_in_days, days, days) to MaterialTheme.colorScheme.error
        }
        ValidityStatus.INVALID_WINDOW -> {
            stringResource(R.string.validity_invalid_window) to MaterialTheme.colorScheme.error
        }
    }

    val allValidityRows = remember(parsed, chainLinkText, remainingText, remainingColor) {
        buildList {
            add(SearchableFieldRow("Not Before", formatInstantDual(parsed.notBefore), mono = true))
            add(SearchableFieldRow("Not After", formatInstantDual(parsed.notAfter), mono = true))
            add(SearchableFieldRow("Status", remainingText, mono = false, valueColor = remainingColor))
            add(SearchableFieldRow("X.509 Version", "v${parsed.version}", mono = false))
            add(
                SearchableFieldRow(
                    "Chain Position",
                    "${parsed.chainIndex + 1} of ${parsed.chainLength} (${parsed.chainRole.name.replace('_', ' ')})",
                    mono = false,
                )
            )
            parsed.alias?.let { alias ->
                add(SearchableFieldRow("KeyStore Alias", alias, mono = true, copyLabel = "KeyStore Alias"))
            }
            chainLinkText?.let { link ->
                add(SearchableFieldRow("Parent Chain Linkage", link, mono = false))
            }
        }
    }
    val filteredValidityRows = remember(allValidityRows, trimmedQuery) {
        allValidityRows.filter { it.matches(trimmedQuery) }
    }
    val selfSignedLabel = when {
        parsed.isSelfSigned -> stringResource(R.string.badge_self_signed)
        parsed.isSelfIssued -> stringResource(R.string.badge_self_issued)
        else -> null
    }
    val matchSelfBadge = selfSignedLabel != null &&
        (trimmedQuery.isEmpty() || selfSignedLabel.contains(trimmedQuery, ignoreCase = true))
    val showValidity = trimmedQuery.isEmpty() || filteredValidityRows.isNotEmpty() || matchSelfBadge

    val allCryptoRows = remember(parsed) {
        buildList {
            add(SearchableFieldRow("Public Key Algorithm", parsed.publicKeyAlgorithm, mono = false))
            parsed.publicKeyCurveOrDetail?.let { detail ->
                add(SearchableFieldRow("Curve / Parameters", detail, mono = false))
            }
            parsed.publicKeySize?.let { bits ->
                add(SearchableFieldRow("Public Key Size", "$bits bits", mono = false))
            }
            add(SearchableFieldRow("Signature Algorithm", parsed.signatureAlgorithm, mono = false))
            add(
                SearchableFieldRow(
                    label = "SHA-256 Fingerprint",
                    value = parsed.sha256Fingerprint,
                    mono = true,
                    copyLabel = "SHA-256 Fingerprint",
                )
            )
            add(
                SearchableFieldRow(
                    label = "SHA-1 Fingerprint",
                    value = parsed.sha1Fingerprint,
                    mono = true,
                    copyLabel = "SHA-1 Fingerprint",
                )
            )
        }
    }
    val filteredCryptoRows = remember(allCryptoRows, trimmedQuery) {
        allCryptoRows.filter { it.matches(trimmedQuery) }
    }
    val showCrypto = trimmedQuery.isEmpty() || filteredCryptoRows.isNotEmpty()

    val filteredStdExtensions = remember(parsed.standardExtensions, trimmedQuery) {
        if (trimmedQuery.isEmpty()) parsed.standardExtensions
        else parsed.standardExtensions.filter { ext ->
            ext.oid.contains(trimmedQuery, ignoreCase = true) ||
                ext.label.contains(trimmedQuery, ignoreCase = true) ||
                ext.value.contains(trimmedQuery, ignoreCase = true) ||
                (ext.critical && "critical".contains(trimmedQuery, ignoreCase = true))
        }
    }

    val filteredAllExtensions = remember(parsed.allExtensions, trimmedQuery) {
        if (trimmedQuery.isEmpty()) parsed.allExtensions
        else parsed.allExtensions.filter { ext ->
            ext.oid.contains(trimmedQuery, ignoreCase = true) ||
                ext.label.contains(trimmedQuery, ignoreCase = true) ||
                ext.decodedValue.contains(trimmedQuery, ignoreCase = true) ||
                ext.fullHex.contains(trimmedQuery, ignoreCase = true) ||
                (ext.critical && "critical".contains(trimmedQuery, ignoreCase = true)) ||
                penSearchTag(ext.isPrivateEnterprise, ext.enterprisePen).contains(trimmedQuery, ignoreCase = true)
        }
    }

    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
    LazyColumn(
        modifier = Modifier
            .widthIn(max = 720.dp)
            .fillMaxSize(),
        contentPadding = PaddingValues(start = 12.dp, end = 12.dp, top = 8.dp, bottom = 24.dp),
    ) {
        if (chain.size > 1) {
            item(key = "chain_selector") {
                ChainSelectorBar(
                    chain = chain,
                    selectedIndex = selectedIndex,
                    chainLinkMatch = chainLinkMatch,
                    onSelectChainIndex = onSelectChainIndex,
                )
                Spacer(modifier = Modifier.height(8.dp))
            }
        }

        item(key = "summary_header") {
            CertificateSummaryHeader(
                parsed = parsed,
                chainLinkMatch = chainLinkMatch,
                isPenFilterActive = isPenFilterActive,
                onTogglePenFilter = {
                    searchQuery = if (isPenFilterActive) "" else PEN_FILTER_TOKEN
                },
            )
        }

        item(key = "oid_search") {
            CompactSearchField(
                query = searchQuery,
                onQueryChange = { searchQuery = it },
                placeholder = stringResource(R.string.search_oids_placeholder),
                modifier = Modifier.padding(bottom = 6.dp),
            )
        }

        if (trimmedQuery.isNotEmpty() &&
            !showIdentity &&
            !showValidity &&
            !showCrypto &&
            filteredStdExtensions.isEmpty() &&
            filteredAllExtensions.isEmpty()
        ) {
            item(key = "no_matches") {
                Text(
                    text = stringResource(R.string.no_matching_fields, trimmedQuery),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(vertical = 16.dp, horizontal = 4.dp),
                )
            }
        }

        if (showIdentity) {
            item(key = "section_identity") {
                CollapsibleSection(
                    title = stringResource(R.string.section_identity),
                    iconRes = R.drawable.ic_badge,
                    isExpanded = isSectionExpanded(SEC_IDENTITY),
                    onToggle = { handleSectionToggle(SEC_IDENTITY) },
                ) {
                    IdentityContent(
                        parsed = parsed,
                        subjectAttributes = filteredSubjectAttrs,
                        issuerAttributes = filteredIssuerAttrs,
                        sanEntries = filteredSans,
                        ianEntries = filteredIans,
                        showSubjectDn = matchSubjectDn,
                        showIssuerDn = matchIssuerDn,
                        showSerialHex = matchSerialHex,
                        showSerialDec = matchSerialDec,
                        onCopy = onCopy,
                    )
                }
            }
        }

        if (showValidity) {
            item(key = "section_validity") {
                CollapsibleSection(
                    title = stringResource(R.string.section_validity),
                    iconRes = R.drawable.ic_schedule,
                    isExpanded = isSectionExpanded(SEC_VALIDITY),
                    onToggle = { handleSectionToggle(SEC_VALIDITY) },
                ) {
                    ValidityContent(
                        rows = filteredValidityRows,
                        parsed = parsed,
                        showSelfBadge = matchSelfBadge,
                        onCopy = onCopy,
                    )
                }
            }
        }

        if (showCrypto) {
            item(key = "section_crypto") {
                CollapsibleSection(
                    title = stringResource(R.string.section_cryptography),
                    iconRes = R.drawable.ic_key,
                    isExpanded = isSectionExpanded(SEC_CRYPTO),
                    onToggle = { handleSectionToggle(SEC_CRYPTO) },
                ) {
                    CryptoContent(rows = filteredCryptoRows, onCopy = onCopy)
                }
            }
        }

        if (filteredStdExtensions.isNotEmpty()) {
            item(key = "section_standard_ext") {
                CollapsibleSection(
                    title = stringResource(R.string.section_standard_extensions),
                    iconRes = R.drawable.ic_policy,
                    isExpanded = isSectionExpanded(SEC_STD_EXT),
                    onToggle = { handleSectionToggle(SEC_STD_EXT) },
                    badge = filteredStdExtensions.size.toString(),
                ) {
                    StandardExtensionsContent(
                        extensions = filteredStdExtensions,
                        onCopy = onCopy,
                    )
                }
            }
        }

        if (filteredAllExtensions.isNotEmpty()) {
            item(key = "section_all_ext") {
                CollapsibleSection(
                    title = stringResource(R.string.section_all_extensions),
                    iconRes = R.drawable.ic_extension,
                    isExpanded = isSectionExpanded(SEC_ALL_EXT),
                    onToggle = { handleSectionToggle(SEC_ALL_EXT) },
                    badge = filteredAllExtensions.size.toString(),
                ) {
                    AllExtensionsContent(
                        extensions = filteredAllExtensions,
                        onCopy = onCopy,
                    )
                }
            }
        }

        if (trimmedQuery.isEmpty()) {
            item(key = "section_raw") {
                CollapsibleSection(
                    title = stringResource(R.string.section_raw),
                    iconRes = R.drawable.ic_data_object,
                    isExpanded = isSectionExpanded(SEC_RAW),
                    onToggle = { handleSectionToggle(SEC_RAW) },
                ) {
                    RawContent(parsed = parsed, onCopy = onCopy)
                }
            }
        }
    }
    }
}

@Composable
private fun ChainSelectorBar(
    chain: List<ParsedCertificate>,
    selectedIndex: Int,
    chainLinkMatch: Boolean?,
    onSelectChainIndex: (Int) -> Unit,
) {
    DisableSelection {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                itemsIndexed(chain) { index, cert ->
                    val roleLabel = when (cert.chainRole) {
                        ChainRole.LEAF -> "Leaf"
                        ChainRole.INTERMEDIATE_CA -> "Intermediate"
                        ChainRole.ROOT_CA -> "Root CA"
                        ChainRole.SINGLE -> "Cert"
                        ChainRole.OTHER -> "Non-CA"
                    }
                    FilterChip(
                        selected = index == selectedIndex,
                        onClick = { onSelectChainIndex(index) },
                        label = {
                            Text(
                                text = "[$index] $roleLabel: ${cert.primaryName.take(22)}",
                                style = MaterialTheme.typography.labelMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                    )
                }
            }

            if (chainLinkMatch != null) {
                val semantic = LocalSemanticColors.current
                val statusColor = if (chainLinkMatch) semantic.validText else MaterialTheme.colorScheme.error
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                    modifier = Modifier.padding(start = 2.dp),
                ) {
                    Icon(
                        painter = painterResource(
                            if (chainLinkMatch) R.drawable.ic_check_circle else R.drawable.ic_warning
                        ),
                        contentDescription = null,
                        tint = statusColor,
                        modifier = Modifier.size(14.dp),
                    )
                    Text(
                        text = stringResource(
                            if (chainLinkMatch) R.string.chain_link_verified else R.string.chain_link_mismatch
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = statusColor,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CertificateSummaryHeader(
    parsed: ParsedCertificate,
    chainLinkMatch: Boolean?,
    isPenFilterActive: Boolean,
    onTogglePenFilter: () -> Unit,
) {
    val semantic = LocalSemanticColors.current
    val (statusLabel, statusBg, statusFg) = when (parsed.validityStatus) {
        ValidityStatus.VALID -> Triple(
            "${stringResource(R.string.badge_valid).uppercase()} · ${parsed.daysUntilExpiry}D",
            if (chainLinkMatch == false) semantic.warningContainer else semantic.validContainer,
            if (chainLinkMatch == false) semantic.onWarningContainer else semantic.onValidContainer,
        )
        ValidityStatus.EXPIRING_SOON -> Triple(
            "${stringResource(R.string.badge_expiring_soon).uppercase()} · ${parsed.daysUntilExpiry}D",
            semantic.warningContainer,
            semantic.onWarningContainer,
        )
        ValidityStatus.EXPIRED -> Triple(
            if (parsed.daysUntilExpiry == 0L) {
                "${stringResource(R.string.badge_expired).uppercase()} · <24H"
            } else {
                "${stringResource(R.string.badge_expired).uppercase()} · ${abs(parsed.daysUntilExpiry)}D AGO"
            },
            MaterialTheme.colorScheme.errorContainer,
            MaterialTheme.colorScheme.onErrorContainer,
        )
        ValidityStatus.NOT_YET_VALID -> Triple(
            "${stringResource(R.string.badge_not_yet_valid).uppercase()} · IN ${parsed.daysUntilValid}D",
            MaterialTheme.colorScheme.errorContainer,
            MaterialTheme.colorScheme.onErrorContainer,
        )
        ValidityStatus.INVALID_WINDOW -> Triple(
            stringResource(R.string.badge_invalid_window).uppercase(),
            MaterialTheme.colorScheme.errorContainer,
            MaterialTheme.colorScheme.onErrorContainer,
        )
    }

    val sourceLabel = when (parsed.source) {
        CertificateSource.KEYCHAIN -> stringResource(R.string.source_keychain)
        CertificateSource.CA_USER_OR_MDM -> stringResource(R.string.source_ca_user)
        CertificateSource.CA_SYSTEM -> stringResource(R.string.source_ca_system)
    }

    val issuerSummary = remember(parsed.issuerAttributes, parsed.issuer) {
        formatIssuerSummary(parsed)
    }

    val keySummary = remember(parsed.publicKeyAlgorithm, parsed.publicKeySize, parsed.publicKeyCurveOrDetail) {
        buildString {
            append(parsed.publicKeyAlgorithm)
            parsed.publicKeySize?.let { append(" · $it") }
            parsed.publicKeyCurveOrDetail?.let { append(" · $it") }
        }
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            shape = RoundedCornerShape(10.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(12.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = parsed.primaryName,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .weight(1f)
                            .padding(end = 8.dp),
                    )
                    StatusPill(
                        text = statusLabel,
                        containerColor = statusBg,
                        contentColor = statusFg,
                    )
                }

                Text(
                    text = stringResource(R.string.summary_issued_by, issuerSummary),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(top = 2.dp),
                )

                Text(
                    text = stringResource(R.string.validity_dates_only_note),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 2.dp),
                )

                FlowRow(
                    modifier = Modifier.padding(top = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    InfoChip(text = sourceLabel)
                    InfoChip(text = keySummary)
                    if (parsed.isSelfSigned) {
                        InfoChip(text = stringResource(R.string.badge_self_signed))
                    } else if (parsed.isSelfIssued) {
                        InfoChip(text = stringResource(R.string.badge_self_issued))
                    }
                    if (parsed.chainLength > 1) {
                        InfoChip(text = "Chain ${parsed.chainIndex + 1}/${parsed.chainLength}")
                    }
                    if (parsed.privateOidCount > 0) {
                        StatusPill(
                            text = pluralStringResource(
                                R.plurals.summary_private_oids_chip,
                                parsed.privateOidCount,
                                parsed.privateOidCount,
                            ),
                            containerColor = if (isPenFilterActive) {
                                MaterialTheme.colorScheme.tertiary
                            } else {
                                MaterialTheme.colorScheme.tertiaryContainer
                            },
                            contentColor = if (isPenFilterActive) {
                                MaterialTheme.colorScheme.onTertiary
                            } else {
                                MaterialTheme.colorScheme.onTertiaryContainer
                            },
                            selected = isPenFilterActive,
                            onClickLabel = stringResource(R.string.action_filter_private_oids),
                            onClick = onTogglePenFilter,
                        )
                    }
                }
            }
        }

        Text(
            text = stringResource(R.string.summary_copy_select_hint),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(start = 4.dp, top = 4.dp, bottom = 6.dp),
        )
    }
}

// ── Section Content Composables ───────────────────────────────────────────

@Composable
private fun IdentityContent(
    parsed: ParsedCertificate,
    subjectAttributes: List<RdnAttribute>,
    issuerAttributes: List<RdnAttribute>,
    sanEntries: List<AlternativeNameEntry>,
    ianEntries: List<AlternativeNameEntry>,
    showSubjectDn: Boolean,
    showIssuerDn: Boolean,
    showSerialHex: Boolean,
    showSerialDec: Boolean,
    onCopy: (String, String) -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        if (subjectAttributes.isNotEmpty()) {
            MicroLabel(text = "Subject Attributes (RDNs)")
            subjectAttributes.forEach { attr ->
                RdnAttributeRow(attr = attr, onCopy = onCopy)
            }
        }

        if (showSubjectDn) {
            FieldRow(
                label = "Subject DN (RFC 2253)",
                value = parsed.subject,
                onCopy = { onCopy("Subject DN", parsed.subject) },
            )
        }

        if (showIssuerDn) {
            FieldRow(
                label = "Issuer DN",
                value = parsed.issuer,
                onCopy = { onCopy("Issuer DN", parsed.issuer) },
            )
        }

        if (issuerAttributes.isNotEmpty()) {
            MicroLabel(text = "Issuer Attributes (RDNs)", topPadding = 8)
            issuerAttributes.forEach { attr ->
                RdnAttributeRow(attr = attr, onCopy = onCopy)
            }
        }

        if (showSerialHex) {
            FieldRow(
                label = "Serial Number (Hex)",
                value = parsed.serialNumberHex,
                onCopy = { onCopy("Serial Number", parsed.serialNumberHex) },
            )
        }

        if (showSerialDec) {
            FieldRow(
                label = "Serial Number (Decimal)",
                value = parsed.serialNumberDecimal,
                onCopy = { onCopy("Serial Decimal", parsed.serialNumberDecimal) },
            )
        }

        if (sanEntries.isNotEmpty()) {
            MicroLabel(text = "Subject Alternative Names (${sanEntries.size})", topPadding = 8)
            sanEntries.forEach { san ->
                AlternativeNameRow(entry = san, onCopy = onCopy)
            }
        }

        if (ianEntries.isNotEmpty()) {
            MicroLabel(text = "Issuer Alternative Names (${ianEntries.size})", topPadding = 8)
            ianEntries.forEach { ian ->
                AlternativeNameRow(entry = ian, onCopy = onCopy)
            }
        }
    }
}

@Composable
private fun RdnAttributeRow(
    attr: RdnAttribute,
    onCopy: (String, String) -> Unit,
) {
    val header = if (attr.shortName != null) {
        "${attr.shortName} · ${attr.label}"
    } else {
        attr.label
    }
    val copyValueLabel = stringResource(R.string.action_copy_value)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .clickable(onClickLabel = copyValueLabel) { onCopy(header, attr.value) }
            .padding(vertical = 4.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        DisableSelection {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = header.uppercase(),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                )
                if (attr.isPrivateEnterprise && attr.enterprisePen != null) {
                    StatusPill(
                        text = stringResource(R.string.badge_private_oid, attr.enterprisePen),
                        containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                        contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                    )
                }
                Icon(
                    painter = painterResource(R.drawable.ic_copy),
                    contentDescription = stringResource(R.string.action_copy_field, header),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                    modifier = Modifier.size(13.dp),
                )
            }
        }
        Text(
            text = attr.value,
            style = MonoBody,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.padding(top = 1.dp),
        )
        if (attr.shortName == null || attr.isPrivateEnterprise) {
            Text(
                text = attr.oid,
                style = MonoMicro,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun AlternativeNameRow(
    entry: AlternativeNameEntry,
    onCopy: (String, String) -> Unit,
) {
    val copyValueLabel = stringResource(R.string.action_copy_value)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .clickable(onClickLabel = copyValueLabel) { onCopy(entry.typeLabel, entry.value) }
            .padding(vertical = 4.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        DisableSelection {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = entry.typeLabel.uppercase(),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                )
                if (entry.isPrivateEnterprise && entry.enterprisePen != null) {
                    StatusPill(
                        text = stringResource(R.string.badge_private_oid, entry.enterprisePen),
                        containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                        contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                    )
                }
                Icon(
                    painter = painterResource(R.drawable.ic_copy),
                    contentDescription = stringResource(R.string.action_copy_field, entry.typeLabel),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                    modifier = Modifier.size(13.dp),
                )
            }
        }
        Text(
            text = entry.value,
            style = MonoBody,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.padding(top = 1.dp),
        )
        entry.oid?.let { oid ->
            Text(
                text = oid,
                style = MonoMicro,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun ValidityContent(
    rows: List<SearchableFieldRow>,
    parsed: ParsedCertificate,
    showSelfBadge: Boolean,
    onCopy: (String, String) -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        rows.forEach { row ->
            FieldRow(
                label = row.label,
                value = row.value,
                mono = row.mono,
                valueColor = row.valueColor,
                onCopy = row.copyLabel?.let { lbl -> { onCopy(lbl, row.value) } },
            )
        }

        if (showSelfBadge) {
            DisableSelection {
                Row(modifier = Modifier.padding(top = 6.dp)) {
                    if (parsed.isSelfSigned) {
                        StatusPill(
                            text = stringResource(R.string.badge_self_signed),
                            containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                            contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                        )
                    } else if (parsed.isSelfIssued) {
                        InfoChip(text = stringResource(R.string.badge_self_issued))
                    }
                }
            }
        }
    }
}

@Composable
private fun CryptoContent(
    rows: List<SearchableFieldRow>,
    onCopy: (String, String) -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        rows.forEach { row ->
            FieldRow(
                label = row.label,
                value = row.value,
                mono = row.mono,
                valueColor = row.valueColor,
                onCopy = row.copyLabel?.let { lbl -> { onCopy(lbl, row.value) } },
            )
        }
    }
}

@Composable
private fun StandardExtensionsContent(
    extensions: List<StandardExtensionEntry>,
    onCopy: (String, String) -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        extensions.forEachIndexed { index, ext ->
            if (index > 0) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
            }
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onCopy(ext.label, ext.value) }
                    .padding(vertical = 7.dp),
            ) {
                DisableSelection {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = ext.label,
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f),
                        )
                        if (ext.critical) {
                            StatusPill(
                                text = stringResource(R.string.badge_critical),
                                containerColor = MaterialTheme.colorScheme.errorContainer,
                                contentColor = MaterialTheme.colorScheme.onErrorContainer,
                            )
                        }
                        Icon(
                            painter = painterResource(R.drawable.ic_copy),
                            contentDescription = stringResource(R.string.action_copy_field, ext.label),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                            modifier = Modifier.size(13.dp),
                        )
                    }
                }
                Text(
                    text = ext.oid,
                    style = MonoMicro,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = ext.value,
                    style = MonoBody,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.padding(top = 3.dp),
                )
            }
        }
    }
}

@Composable
private fun AllExtensionsContent(
    extensions: List<ExtensionEntry>,
    onCopy: (String, String) -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        extensions.forEachIndexed { index, ext ->
            if (index > 0) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
            }
            ExtensionRow(ext = ext, onCopy = onCopy)
        }
    }
}

@Composable
private fun ExtensionRow(
    ext: ExtensionEntry,
    onCopy: (String, String) -> Unit,
) {
    var showFullDecoded by rememberSaveable(ext.oid, ext.decodedValue.hashCode()) { mutableStateOf(false) }
    var isDecodedOverflowing by remember(ext.decodedValue) { mutableStateOf(false) }
    var showHex by rememberSaveable(ext.oid, "hex") { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 7.dp),
    ) {
        // Row 1: Extension name + status pills + Copy Decoded ASN.1 button (non-overlapping target)
        DisableSelection {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = ext.label,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (ext.critical) {
                    StatusPill(
                        text = stringResource(R.string.badge_critical),
                        containerColor = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer,
                    )
                }
                if (ext.isPrivateEnterprise && ext.enterprisePen != null) {
                    StatusPill(
                        text = stringResource(R.string.badge_private_oid, ext.enterprisePen),
                        containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                        contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                    )
                }
                IconButton(
                    onClick = { onCopy("${ext.label} (Decoded)", ext.decodedValue) },
                    modifier = Modifier.size(48.dp),
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_copy),
                        contentDescription = stringResource(R.string.action_copy_field, "${ext.label} (Decoded)"),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.8f),
                        modifier = Modifier.size(14.dp),
                    )
                }
            }
        }

        // Row 2: OID line with dedicated tap-to-copy target
        val copyOidLabel = stringResource(R.string.action_copy_field, "OID")
        Row(
            modifier = Modifier
                .heightIn(min = 48.dp)
                .clickable(onClickLabel = copyOidLabel) { onCopy("OID", ext.oid) }
                .padding(vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = ext.oid,
                style = MonoMicro,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(modifier = Modifier.width(5.dp))
            DisableSelection {
                Icon(
                    painter = painterResource(R.drawable.ic_copy),
                    contentDescription = stringResource(R.string.action_copy_field, "OID"),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f),
                    modifier = Modifier.size(11.dp),
                )
            }
        }

        // Row 3: Decoded ASN.1 shown directly (no redundant "Decoded ASN.1" label)
        Text(
            text = ext.decodedValue,
            style = MonoBody,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = if (showFullDecoded) Int.MAX_VALUE else 8,
            overflow = TextOverflow.Ellipsis,
            onTextLayout = { result ->
                if (!showFullDecoded) {
                    isDecodedOverflowing = result.hasVisualOverflow
                }
            },
            modifier = Modifier.padding(top = 3.dp),
        )

        // Row 4: Non-overlapping action row (Show More / Show Hex / Copy Hex)
        val hasDecodedToggle = isDecodedOverflowing || showFullDecoded
        val hasHex = ext.fullHex.isNotEmpty()
        if (hasDecodedToggle || hasHex) {
            DisableSelection {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    if (hasDecodedToggle) {
                        Text(
                            text = stringResource(
                                if (showFullDecoded) R.string.action_show_less else R.string.action_show_more
                            ).uppercase(),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .clickable(role = Role.Button) { showFullDecoded = !showFullDecoded }
                                .wrapContentHeight(Alignment.CenterVertically),
                        )
                    }
                    if (hasHex) {
                        Text(
                            text = if (showHex) {
                                stringResource(R.string.action_hide_hex)
                            } else {
                                stringResource(R.string.action_show_hex, ext.fullHex.length / 2)
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .clickable(role = Role.Button) { showHex = !showHex }
                                .wrapContentHeight(Alignment.CenterVertically),
                        )
                        if (showHex) {
                            Text(
                                text = stringResource(R.string.action_copy_hex),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .clickable(role = Role.Button) { onCopy("${ext.label} (Hex)", ext.fullHex) }
                                    .wrapContentHeight(Alignment.CenterVertically),
                            )
                        }
                    }
                }
            }
        }

        // Row 5: Collapsible raw hex dump
        AnimatedVisibility(visible = showHex && hasHex) {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                shape = RoundedCornerShape(6.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 2.dp),
            ) {
                Text(
                    text = ext.fullHex,
                    style = MonoMicro,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(8.dp),
                )
            }
        }
    }
}

@Composable
private fun RawContent(
    parsed: ParsedCertificate,
    onCopy: (String, String) -> Unit,
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        if (!parsed.rawPem.isNullOrEmpty()) {
            RawBlock(
                title = "PEM",
                text = parsed.rawPem,
                copyLabel = "PEM",
                onCopy = onCopy,
            )
        }
        RawBlock(
            title = "DER (HEX · ${parsed.rawDerHex.length / 2} B)",
            text = parsed.rawDerHex,
            copyLabel = "DER Hex",
            onCopy = onCopy,
        )
    }
}

@Composable
private fun RawBlock(
    title: String,
    text: String,
    copyLabel: String,
    onCopy: (String, String) -> Unit,
) {
    var showAll by rememberSaveable(title, text.hashCode()) { mutableStateOf(false) }
    var isOverflowing by remember(text) { mutableStateOf(false) }

    Column(modifier = Modifier.fillMaxWidth()) {
        MicroLabel(text = title)
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            shape = RoundedCornerShape(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 4.dp),
        ) {
            Text(
                text = text,
                style = MonoMicro,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = if (showAll) Int.MAX_VALUE else 6,
                overflow = TextOverflow.Ellipsis,
                onTextLayout = { result ->
                    if (!showAll) {
                        isOverflowing = result.hasVisualOverflow
                    }
                },
                modifier = Modifier.padding(10.dp),
            )
        }
        DisableSelection {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (isOverflowing || showAll) {
                    Text(
                        text = stringResource(
                            if (showAll) R.string.action_show_less else R.string.action_show_more
                        ).uppercase(),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier
                            .clickable { showAll = !showAll }
                            .padding(vertical = 6.dp),
                    )
                }
                Spacer(modifier = Modifier.weight(1f))
                Text(
                    text = stringResource(R.string.action_copy_short),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier
                        .clickable { onCopy(copyLabel, text) }
                        .padding(vertical = 6.dp),
                )
            }
        }
    }
}

// ── Reusable UI Helper Composables ────────────────────────────────────────

@Composable
private fun CollapsibleSection(
    title: String,
    @DrawableRes iconRes: Int,
    isExpanded: Boolean,
    onToggle: () -> Unit,
    badge: String? = null,
    content: @Composable () -> Unit,
) {
    val chevronRotation by animateFloatAsState(
        targetValue = if (isExpanded) 180f else 0f,
        label = "SectionChevron",
    )

    val sectionStateDesc = stringResource(
        if (isExpanded) R.string.state_expanded else R.string.state_collapsed,
    )

    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .semantics { stateDescription = sectionStateDesc }
                .clickable(role = Role.Button, onClick = onToggle)
                .padding(vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                painter = painterResource(iconRes),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
            )
            if (badge != null) {
                Text(
                    text = badge,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(end = 6.dp),
                )
            }
            Icon(
                painter = painterResource(R.drawable.ic_expand_more),
                contentDescription = stringResource(
                    if (isExpanded) R.string.action_collapse_section else R.string.action_expand_section,
                    title,
                ),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier
                    .size(18.dp)
                    .rotate(chevronRotation),
            )
        }

        AnimatedVisibility(visible = isExpanded) {
            SelectionContainer {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 28.dp, bottom = 10.dp),
                ) {
                    content()
                }
            }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
    }
}

@Composable
private fun FieldRow(
    label: String,
    value: String,
    mono: Boolean = true,
    valueColor: Color = Color.Unspecified,
    onCopy: (() -> Unit)? = null,
) {
    val copyValueLabel = stringResource(R.string.action_copy_value)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .then(
                if (onCopy != null) {
                    Modifier
                        .heightIn(min = 48.dp)
                        .clickable(onClickLabel = copyValueLabel) { onCopy() }
                } else {
                    Modifier
                }
            )
            .padding(vertical = 5.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        DisableSelection {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = label.uppercase(),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                )
                if (onCopy != null) {
                    Icon(
                        painter = painterResource(R.drawable.ic_copy),
                        contentDescription = stringResource(R.string.action_copy_field, label),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                        modifier = Modifier.size(13.dp),
                    )
                }
            }
        }
        Text(
            text = value,
            style = if (mono) MonoBody else MaterialTheme.typography.bodyMedium,
            color = if (valueColor == Color.Unspecified) MaterialTheme.colorScheme.onSurface else valueColor,
            modifier = Modifier.padding(top = 1.dp),
        )
    }
}

@Composable
private fun MicroLabel(
    text: String,
    topPadding: Int = 0,
) {
    DisableSelection {
        Text(
            text = text.uppercase(),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = topPadding.dp, bottom = 2.dp),
        )
    }
}

@Composable
private fun InfoChip(text: String) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        shape = RoundedCornerShape(50),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
        )
    }
}

@Composable
internal fun StatusPill(
    text: String,
    containerColor: Color,
    contentColor: Color,
    selected: Boolean? = null,
    onClickLabel: String? = null,
    onClick: (() -> Unit)? = null,
) {
    Surface(
        color = containerColor,
        shape = RoundedCornerShape(50),
        modifier = if (onClick != null) {
            Modifier
                .semantics {
                    if (selected != null) {
                        this.selected = selected
                    }
                }
                .clickable(role = Role.Button, onClickLabel = onClickLabel, onClick = onClick)
        } else {
            Modifier
        },
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Medium,
            color = contentColor,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
        )
    }
}

@Composable
internal fun CompactSearchField(
    query: String,
    onQueryChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
) {
    DisableSelection {
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            shape = RoundedCornerShape(8.dp),
            modifier = modifier.fillMaxWidth(),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .padding(horizontal = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_search),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(15.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                BasicTextField(
                    value = query,
                    onValueChange = onQueryChange,
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodySmall.copy(
                        color = MaterialTheme.colorScheme.onSurface,
                    ),
                    cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                    modifier = Modifier
                        .weight(1f)
                        .semantics { contentDescription = placeholder },
                    decorationBox = { innerTextField ->
                        Box(contentAlignment = Alignment.CenterStart) {
                            if (query.isEmpty()) {
                                Text(
                                    text = placeholder,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            innerTextField()
                        }
                    },
                )
                if (query.isNotEmpty()) {
                    Box(
                        modifier = Modifier
                            .size(48.dp)
                            .clickable { onQueryChange("") },
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_close),
                            contentDescription = stringResource(R.string.action_clear_search),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(14.dp),
                        )
                    }
                }
            }
        }
    }
}

// ── Pure Formatting & Clipboard Helpers ───────────────────────────────────

private fun formatIssuerSummary(parsed: ParsedCertificate): String {
    val cn = parsed.issuerAttributes.firstOrNull { it.shortName == "CN" }?.value?.takeIf { it.isNotBlank() }
    val org = parsed.issuerAttributes.firstOrNull { it.shortName == "O" }?.value?.takeIf { it.isNotBlank() }
    val ou = parsed.issuerAttributes.firstOrNull { it.shortName == "OU" }?.value?.takeIf { it.isNotBlank() }
    return when {
        cn != null && org != null && !cn.equals(org, ignoreCase = true) -> "$cn · $org"
        cn != null -> cn
        org != null -> org
        ou != null -> ou
        else -> parsed.issuer
    }
}

private fun penSearchTag(isPrivate: Boolean, pen: String?): String =
    if (isPrivate) "Private OID PEN #${pen.orEmpty()}" else ""

private fun formatInstantDual(instant: Instant): String {
    val localFormatter = LOCAL_FORMATTER.withZone(ZoneId.systemDefault())
    return "${UTC_FORMATTER.format(instant)}\n(${localFormatter.format(instant)})"
}

private fun copyTextToClipboard(
    context: Context,
    label: String,
    text: String,
    snackbarHostState: SnackbarHostState,
    scope: CoroutineScope,
) {
    try {
        val clipboard = context.getSystemService(ClipboardManager::class.java)
        if (clipboard == null) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    message = context.getString(R.string.copy_failed, "clipboard service unavailable"),
                    duration = SnackbarDuration.Short,
                )
            }
            return
        }
        clipboard.setPrimaryClip(ClipData.newPlainText(label, text))
        // Android 13+ (API 33+) shows a native clipboard confirmation overlay automatically.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            scope.launch {
                snackbarHostState.showSnackbar(
                    message = context.getString(R.string.copied_to_clipboard, label),
                    duration = SnackbarDuration.Short,
                )
            }
        }
    } catch (e: Exception) {
        scope.launch {
            snackbarHostState.showSnackbar(
                message = context.getString(R.string.copy_failed, e.message ?: "unknown"),
                duration = SnackbarDuration.Short,
            )
        }
    }
}
