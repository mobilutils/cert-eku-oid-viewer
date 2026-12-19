package io.github.mobilutils.certificate_viewer_ext_attr_oids.ui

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
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.mobilutils.certificate_viewer_ext_attr_oids.R
import io.github.mobilutils.certificate_viewer_ext_attr_oids.data.EnterpriseProfileManager
import io.github.mobilutils.certificate_viewer_ext_attr_oids.data.EnterpriseProfileState
import io.github.mobilutils.certificate_viewer_ext_attr_oids.data.ProfileMode
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.AlternativeNameEntry
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.CertificateSource
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.ChainRole
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.ExtensionEntry
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.ParsedCertificate
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.RdnAttribute
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.StandardExtensionEntry
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.ValidityStatus
import io.github.mobilutils.certificate_viewer_ext_attr_oids.parser.CertParser
import io.github.mobilutils.certificate_viewer_ext_attr_oids.ui.theme.LocalSemanticColors
import io.github.mobilutils.certificate_viewer_ext_attr_oids.viewmodel.CertViewModel
import io.github.mobilutils.certificate_viewer_ext_attr_oids.viewmodel.CertViewState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

private val UTC_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC)

private val LOCAL_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm z").withZone(ZoneId.systemDefault())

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

    var expandAllEpoch by rememberSaveable { mutableIntStateOf(0) }
    var expandAllTarget by rememberSaveable { mutableStateOf(true) }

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
                                color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.8f),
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
                                expandAllTarget = !expandAllTarget
                                expandAllEpoch += 1
                            },
                        ) {
                            Icon(
                                painter = painterResource(
                                    if (expandAllTarget) R.drawable.ic_unfold_less else R.drawable.ic_unfold_more
                                ),
                                contentDescription = stringResource(
                                    if (expandAllTarget) R.string.action_collapse_all else R.string.action_expand_all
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
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    titleContentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    actionIconContentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    navigationIconContentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                ),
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
                        onSelectCertificate = { onLaunchKeyChainPicker(defaultHints) },
                        onOpenCaSheet = { viewModel.openCaSheet() },
                    )

                    is CertViewState.Success -> CertificateDetailView(
                        chain = currentState.chain,
                        selectedIndex = currentState.selectedIndex,
                        onSelectChainIndex = { viewModel.selectChainIndex(it) },
                        expandAllEpoch = expandAllEpoch,
                        expandAllTarget = expandAllTarget,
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

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        // Profile / Container context card (common phone, COPE, Work Profile, COBO)
        ProfileContextBanner(
            profileState = profileState,
            onSwitchProfile = onSwitchProfile,
        )

        Spacer(modifier = Modifier.height(4.dp))

        Icon(
            painter = painterResource(R.drawable.ic_shield),
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(56.dp),
        )

        Text(
            text = stringResource(R.string.app_name),
            style = MaterialTheme.typography.headlineMedium,
            fontWeight = FontWeight.SemiBold,
        )

        Text(
            text = stringResource(R.string.home_subtitle),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        // Primary actions: Installed KeyChain credentials + Installed Trusted CAs
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp),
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

        // MDM Managed App Configuration quick-select alias chips (when pushed by EMM)
        if (profileState.managedConfig.preconfiguredAliases.isNotEmpty()) {
            OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = stringResource(R.string.home_mdm_aliases_header),
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        profileState.managedConfig.preconfiguredAliases.forEach { alias ->
                            AssistChip(
                                onClick = { onFetchAliasDirect(alias) },
                                label = { Text(alias, fontFamily = FontFamily.Monospace) },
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

        // Expandable Advanced / MDM Query Options (Direct Alias Fetch + Host/Port/KeyType hints)
        OutlinedCard(
            modifier = Modifier
                .fillMaxWidth()
                .animateContentSize(animationSpec = tween(250)),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showAdvanced = !showAdvanced }
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_tune),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp),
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
                        modifier = Modifier
                            .size(20.dp)
                            .rotate(rotation),
                    )
                }

                AnimatedVisibility(visible = showAdvanced) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 14.dp, end = 14.dp, bottom = 14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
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

        // Enterprise / Android container isolation helper note
        Surface(
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
            shape = MaterialTheme.shapes.medium,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = stringResource(R.string.home_container_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(12.dp),
            )
        }
    }
}

@Composable
private fun ProfileContextBanner(
    profileState: EnterpriseProfileState,
    onSwitchProfile: (android.os.UserHandle) -> Unit,
) {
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
            MaterialTheme.colorScheme.surfaceVariant,
            MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = containerColor),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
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
        CircularProgressIndicator()
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.loading_certificate),
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun ErrorView(
    message: String,
    onSelectCertificate: () -> Unit,
    onOpenCaSheet: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
    ) {
        Icon(
            painter = painterResource(R.drawable.ic_error),
            contentDescription = null,
            tint = MaterialTheme.colorScheme.error,
            modifier = Modifier.size(48.dp),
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
        Spacer(modifier = Modifier.height(8.dp))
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

@Composable
private fun CertificateDetailView(
    chain: List<ParsedCertificate>,
    selectedIndex: Int,
    onSelectChainIndex: (Int) -> Unit,
    expandAllEpoch: Int,
    expandAllTarget: Boolean,
    onCopy: (label: String, value: String) -> Unit,
) {
    val parsed = chain[selectedIndex.coerceIn(chain.indices)]
    val parentCert = chain.getOrNull(selectedIndex + 1)
    val chainLinkMatch = remember(parsed, parentCert) {
        if (parentCert != null) CertParser.isChainLinkMatched(parsed, parentCert) else null
    }

    var searchQuery by rememberSaveable { mutableStateOf("") }
    val trimmedQuery = searchQuery.trim()

    val filteredSubjectAttrs = remember(parsed.subjectAttributes, trimmedQuery) {
        if (trimmedQuery.isEmpty()) parsed.subjectAttributes
        else parsed.subjectAttributes.filter { attr ->
            attr.oid.contains(trimmedQuery, ignoreCase = true) ||
                attr.label.contains(trimmedQuery, ignoreCase = true) ||
                (attr.shortName?.contains(trimmedQuery, ignoreCase = true) == true) ||
                attr.value.contains(trimmedQuery, ignoreCase = true)
        }
    }

    val filteredSans = remember(parsed.subjectAlternativeNames, trimmedQuery) {
        if (trimmedQuery.isEmpty()) parsed.subjectAlternativeNames
        else parsed.subjectAlternativeNames.filter { san ->
            san.typeLabel.contains(trimmedQuery, ignoreCase = true) ||
                san.value.contains(trimmedQuery, ignoreCase = true) ||
                (san.oid?.contains(trimmedQuery, ignoreCase = true) == true) ||
                (san.oidLabel?.contains(trimmedQuery, ignoreCase = true) == true)
        }
    }

    val filteredStdExtensions = remember(parsed.standardExtensions, trimmedQuery) {
        if (trimmedQuery.isEmpty()) parsed.standardExtensions
        else parsed.standardExtensions.filter { ext ->
            ext.oid.contains(trimmedQuery, ignoreCase = true) ||
                ext.label.contains(trimmedQuery, ignoreCase = true) ||
                ext.value.contains(trimmedQuery, ignoreCase = true)
        }
    }

    val filteredAllExtensions = remember(parsed.allExtensions, trimmedQuery) {
        if (trimmedQuery.isEmpty()) parsed.allExtensions
        else parsed.allExtensions.filter { ext ->
            ext.oid.contains(trimmedQuery, ignoreCase = true) ||
                ext.label.contains(trimmedQuery, ignoreCase = true) ||
                ext.decodedValue.contains(trimmedQuery, ignoreCase = true) ||
                ext.fullHex.contains(trimmedQuery, ignoreCase = true)
        }
    }

    SelectionContainer {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // ── Chain Switcher (when chain.size > 1) ──────────────────
            if (chain.size > 1) {
                item(key = "chain_selector") {
                    ChainSelectorBar(
                        chain = chain,
                        selectedIndex = selectedIndex,
                        chainLinkMatch = chainLinkMatch,
                        onSelectChainIndex = onSelectChainIndex,
                    )
                }
            }

            // ── At-a-Glance Summary Header Card ───────────────────────
            item(key = "summary_header") {
                CertificateSummaryCard(parsed = parsed)
            }

            // ── Search / Filter OIDs & Attributes ─────────────────────
            item(key = "oid_search") {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    placeholder = {
                        Text(text = stringResource(R.string.search_oids_placeholder))
                    },
                    leadingIcon = {
                        Icon(
                            painter = painterResource(R.drawable.ic_search),
                            contentDescription = null,
                        )
                    },
                    trailingIcon = {
                        if (searchQuery.isNotEmpty()) {
                            IconButton(onClick = { searchQuery = "" }) {
                                Icon(
                                    painter = painterResource(R.drawable.ic_close),
                                    contentDescription = stringResource(R.string.action_clear_search),
                                )
                            }
                        }
                    },
                )
            }

            val showIdentity = trimmedQuery.isEmpty() ||
                filteredSubjectAttrs.isNotEmpty() ||
                filteredSans.isNotEmpty() ||
                parsed.subject.contains(trimmedQuery, ignoreCase = true) ||
                parsed.issuer.contains(trimmedQuery, ignoreCase = true) ||
                parsed.serialNumberHex.contains(trimmedQuery, ignoreCase = true)

            if (trimmedQuery.isNotEmpty() &&
                !showIdentity &&
                filteredStdExtensions.isEmpty() &&
                filteredAllExtensions.isEmpty()
            ) {
                item(key = "no_matches") {
                    Text(
                        text = stringResource(R.string.no_matching_fields, trimmedQuery),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }

            // ── 1. Identity & Subject Attributes ──────────────────────
            if (showIdentity) {
                item(key = "section_identity") {
                    ExpandableSectionCard(
                        title = stringResource(R.string.section_identity),
                        iconRes = R.drawable.ic_badge,
                        expandAllEpoch = expandAllEpoch,
                        expandAllTarget = expandAllTarget,
                    ) {
                        IdentityContent(
                            parsed = parsed,
                            subjectAttributes = filteredSubjectAttrs,
                            sanEntries = filteredSans,
                            onCopy = onCopy,
                        )
                    }
                }
            }

            // ── 2. Validity & Chain Status ────────────────────────────
            if (trimmedQuery.isEmpty()) {
                item(key = "section_validity") {
                    ExpandableSectionCard(
                        title = stringResource(R.string.section_validity),
                        iconRes = R.drawable.ic_schedule,
                        expandAllEpoch = expandAllEpoch,
                        expandAllTarget = expandAllTarget,
                    ) {
                        ValidityContent(parsed = parsed, chainLinkMatch = chainLinkMatch)
                    }
                }
            }

            // ── 3. Cryptography & Raw Formats ─────────────────────────
            if (trimmedQuery.isEmpty()) {
                item(key = "section_crypto") {
                    ExpandableSectionCard(
                        title = stringResource(R.string.section_cryptography),
                        iconRes = R.drawable.ic_key,
                        expandAllEpoch = expandAllEpoch,
                        expandAllTarget = expandAllTarget,
                    ) {
                        CryptoContent(parsed = parsed, onCopy = onCopy)
                    }
                }
            }

            // ── 4. Decoded Standard & Enterprise Extensions ───────────
            if (filteredStdExtensions.isNotEmpty()) {
                item(key = "section_standard_ext") {
                    ExpandableSectionCard(
                        title = stringResource(R.string.section_standard_extensions),
                        iconRes = R.drawable.ic_verified_user,
                        expandAllEpoch = expandAllEpoch,
                        expandAllTarget = expandAllTarget,
                    ) {
                        StandardExtensionsContent(
                            extensions = filteredStdExtensions,
                            onCopy = onCopy,
                        )
                    }
                }
            }

            // ── 5. All Extensions & OIDs (incl. Private Enterprise OIDs) ──
            if (filteredAllExtensions.isNotEmpty()) {
                item(key = "section_all_ext") {
                    ExpandableSectionCard(
                        title = stringResource(R.string.section_all_extensions, filteredAllExtensions.size),
                        iconRes = R.drawable.ic_extension,
                        expandAllEpoch = expandAllEpoch,
                        expandAllTarget = expandAllTarget,
                    ) {
                        AllExtensionsContent(
                            extensions = filteredAllExtensions,
                            onCopy = onCopy,
                        )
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
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            itemsIndexed(chain) { index, cert ->
                val roleLabel = when (cert.chainRole) {
                    ChainRole.LEAF -> "Leaf"
                    ChainRole.INTERMEDIATE_CA -> "Intermediate"
                    ChainRole.ROOT_CA -> "Root CA"
                    ChainRole.SINGLE -> "Cert"
                }
                FilterChip(
                    selected = index == selectedIndex,
                    onClick = { onSelectChainIndex(index) },
                    label = {
                        Text(
                            text = "[$index] $roleLabel: ${cert.primaryName.take(22)}",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                )
            }
        }

        if (chainLinkMatch != null) {
            val semantic = LocalSemanticColors.current
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Icon(
                    painter = painterResource(
                        if (chainLinkMatch) R.drawable.ic_check_circle else R.drawable.ic_warning
                    ),
                    contentDescription = null,
                    tint = if (chainLinkMatch) semantic.onValidContainer else MaterialTheme.colorScheme.error,
                    modifier = Modifier.size(16.dp),
                )
                Text(
                    text = stringResource(
                        if (chainLinkMatch) R.string.chain_link_verified else R.string.chain_link_mismatch
                    ),
                    style = MaterialTheme.typography.labelSmall,
                    color = if (chainLinkMatch) semantic.onValidContainer else MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CertificateSummaryCard(parsed: ParsedCertificate) {
    val semantic = LocalSemanticColors.current
    val (statusLabel, statusBg, statusFg) = when (parsed.validityStatus) {
        ValidityStatus.VALID -> Triple(
            "${stringResource(R.string.badge_valid)} • ${parsed.daysUntilExpiry}d left",
            semantic.validContainer,
            semantic.onValidContainer,
        )
        ValidityStatus.EXPIRING_SOON -> Triple(
            "${stringResource(R.string.badge_expiring_soon)} • ${parsed.daysUntilExpiry}d left",
            semantic.warningContainer,
            semantic.onWarningContainer,
        )
        ValidityStatus.EXPIRED -> Triple(
            "${stringResource(R.string.badge_expired)} • ${kotlin.math.abs(parsed.daysUntilExpiry)}d ago",
            MaterialTheme.colorScheme.errorContainer,
            MaterialTheme.colorScheme.onErrorContainer,
        )
        ValidityStatus.NOT_YET_VALID -> Triple(
            "${stringResource(R.string.badge_not_yet_valid)} • in ${parsed.daysUntilValid}d",
            MaterialTheme.colorScheme.errorContainer,
            MaterialTheme.colorScheme.onErrorContainer,
        )
    }

    val sourceLabel = when (parsed.source) {
        CertificateSource.KEYCHAIN -> stringResource(R.string.source_keychain)
        CertificateSource.CA_USER_OR_MDM -> stringResource(R.string.source_ca_user)
        CertificateSource.CA_SYSTEM -> stringResource(R.string.source_ca_system)
    }

    val keySummary = buildString {
        append(parsed.publicKeyAlgorithm)
        parsed.publicKeySize?.let { append(" $it-bit") }
        parsed.publicKeyCurveOrDetail?.let { append(" • $it") }
    }

    Card(
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.65f),
        ),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = parsed.primaryName,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSecondaryContainer,
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                StatusPill(text = statusLabel, containerColor = statusBg, contentColor = statusFg)
                StatusPill(
                    text = sourceLabel,
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                )
                StatusPill(
                    text = keySummary,
                    containerColor = MaterialTheme.colorScheme.surface,
                    contentColor = MaterialTheme.colorScheme.onSurface,
                )
                if (parsed.chainLength > 1) {
                    StatusPill(
                        text = "Chain ${parsed.chainIndex + 1}/${parsed.chainLength}",
                        containerColor = MaterialTheme.colorScheme.surface,
                        contentColor = MaterialTheme.colorScheme.onSurface,
                    )
                }
                if (parsed.privateOidCount > 0) {
                    StatusPill(
                        text = "${parsed.privateOidCount} Private OID(s)",
                        containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                        contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                    )
                }
            }
        }
    }
}

@Composable
private fun StatusPill(
    text: String,
    containerColor: androidx.compose.ui.graphics.Color,
    contentColor: androidx.compose.ui.graphics.Color,
) {
    Surface(
        color = containerColor,
        shape = MaterialTheme.shapes.small,
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Medium,
            color = contentColor,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
        )
    }
}

// ── Section Content Composables ───────────────────────────────────────────

@Composable
private fun IdentityContent(
    parsed: ParsedCertificate,
    subjectAttributes: List<RdnAttribute>,
    sanEntries: List<AlternativeNameEntry>,
    onCopy: (String, String) -> Unit,
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        // Structured Subject RDN Attributes (includes private company OIDs in Subject DN)
        if (subjectAttributes.isNotEmpty()) {
            Text(
                text = "Subject Attributes (RDNs)",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
            )
            subjectAttributes.forEach { attr ->
                RdnAttributeRow(attr = attr, onCopy = onCopy)
            }
        }

        CopyableDetailRow(
            label = "Subject DN (RFC 2253)",
            value = parsed.subject,
            onCopy = { onCopy("Subject DN", parsed.subject) },
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        CopyableDetailRow(
            label = "Issuer DN",
            value = parsed.issuer,
            onCopy = { onCopy("Issuer DN", parsed.issuer) },
        )

        CopyableDetailRow(
            label = "Serial Number (Hex)",
            value = parsed.serialNumberHex,
            onCopy = { onCopy("Serial Number", parsed.serialNumberHex) },
        )

        CopyableDetailRow(
            label = "Serial Number (Decimal)",
            value = parsed.serialNumberDecimal,
            onCopy = { onCopy("Serial Decimal", parsed.serialNumberDecimal) },
        )

        if (sanEntries.isNotEmpty()) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Text(
                text = "Subject Alternative Names (${sanEntries.size})",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
            )
            sanEntries.forEach { san ->
                AlternativeNameRow(entry = san, onCopy = onCopy)
            }
        }

        if (parsed.issuerAlternativeNames.isNotEmpty()) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Text(
                text = "Issuer Alternative Names (${parsed.issuerAlternativeNames.size})",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
            )
            parsed.issuerAlternativeNames.forEach { ian ->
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
        "${attr.shortName} • ${attr.label}"
    } else {
        attr.label
    }
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = header,
                style = MaterialTheme.typography.labelMedium,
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
            CopyIconButton(label = header, onClick = { onCopy(header, attr.value) })
        }
        Text(
            text = attr.value,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = FontFamily.Monospace,
        )
        if (attr.shortName == null || attr.isPrivateEnterprise) {
            Text(
                text = "OID: ${attr.oid}",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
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
    Surface(
        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.7f),
        shape = MaterialTheme.shapes.small,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = entry.typeLabel,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.weight(1f),
                )
                if (entry.isPrivateEnterprise && entry.enterprisePen != null) {
                    StatusPill(
                        text = stringResource(R.string.badge_private_oid, entry.enterprisePen),
                        containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                        contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                    )
                }
                CopyIconButton(label = entry.typeLabel, onClick = { onCopy(entry.typeLabel, entry.value) })
            }
            Text(
                text = entry.value,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
            entry.oid?.let { oid ->
                Text(
                    text = "OID: $oid",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun ValidityContent(
    parsed: ParsedCertificate,
    chainLinkMatch: Boolean?,
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        SimpleDetailRow(
            label = "Not Before",
            value = formatInstantDual(parsed.notBefore),
        )
        SimpleDetailRow(
            label = "Not After",
            value = formatInstantDual(parsed.notAfter),
        )
        SimpleDetailRow(
            label = "X.509 Version",
            value = "v${parsed.version}",
        )
        SimpleDetailRow(
            label = "Chain Position",
            value = "${parsed.chainIndex + 1} of ${parsed.chainLength} (${parsed.chainRole.name.replace('_', ' ')})",
        )
        parsed.alias?.let { alias ->
            SimpleDetailRow(label = "KeyStore Alias", value = alias)
        }

        if (parsed.isSelfSigned) {
            StatusPill(
                text = stringResource(R.string.badge_self_signed),
                containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
            )
        } else if (parsed.isSelfIssued) {
            StatusPill(
                text = stringResource(R.string.badge_self_issued),
                containerColor = MaterialTheme.colorScheme.surface,
                contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        if (chainLinkMatch != null) {
            SimpleDetailRow(
                label = "Parent Chain Linkage",
                value = stringResource(
                    if (chainLinkMatch) R.string.chain_link_verified else R.string.chain_link_mismatch
                ),
            )
        }
    }
}

@Composable
private fun CryptoContent(
    parsed: ParsedCertificate,
    onCopy: (String, String) -> Unit,
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        SimpleDetailRow(label = "Public Key Algorithm", value = parsed.publicKeyAlgorithm)
        parsed.publicKeyCurveOrDetail?.let { detail ->
            SimpleDetailRow(label = "Curve / Parameters", value = detail)
        }
        parsed.publicKeySize?.let { bits ->
            SimpleDetailRow(label = "Public Key Size", value = "$bits bits")
        }
        SimpleDetailRow(label = "Signature Algorithm", value = parsed.signatureAlgorithm)

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        CopyableDetailRow(
            label = "SHA-256 Fingerprint",
            value = parsed.sha256Fingerprint,
            onCopy = { onCopy("SHA-256 Fingerprint", parsed.sha256Fingerprint) },
        )
        CopyableDetailRow(
            label = "SHA-1 Fingerprint",
            value = parsed.sha1Fingerprint,
            onCopy = { onCopy("SHA-1 Fingerprint", parsed.sha1Fingerprint) },
        )

        if (!parsed.rawPem.isNullOrEmpty()) {
            ExpandableCopyableBlock(
                label = "PEM (Certificate)",
                fullValue = parsed.rawPem,
                collapsedMaxLines = 5,
                onCopy = { onCopy("PEM", parsed.rawPem) },
            )
        }

        ExpandableCopyableBlock(
            label = "DER (Hex, ${parsed.rawDerHex.length / 2} bytes)",
            fullValue = parsed.rawDerHex,
            collapsedMaxLines = 3,
            onCopy = { onCopy("DER Hex", parsed.rawDerHex) },
        )
    }
}

@Composable
private fun StandardExtensionsContent(
    extensions: List<StandardExtensionEntry>,
    onCopy: (String, String) -> Unit,
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        extensions.forEachIndexed { index, ext ->
            if (index > 0) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            }
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = ext.label,
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.weight(1f),
                    )
                    if (ext.critical) {
                        StatusPill(
                            text = stringResource(R.string.badge_critical),
                            containerColor = MaterialTheme.colorScheme.errorContainer,
                            contentColor = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                    CopyIconButton(label = ext.label, onClick = { onCopy(ext.label, ext.value) })
                }
                Text(
                    text = ext.oid,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = ext.value,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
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
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        extensions.forEach { ext ->
            ExtensionCard(ext = ext, onCopy = onCopy)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ExtensionCard(
    ext: ExtensionEntry,
    onCopy: (String, String) -> Unit,
) {
    Surface(
        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.75f),
        shape = MaterialTheme.shapes.medium,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = ext.label,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.weight(1f),
                )
                CopyIconButton(label = "OID", onClick = { onCopy("OID", ext.oid) })
            }

            Text(
                text = ext.oid,
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            if (ext.critical || ext.isPrivateEnterprise) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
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
                }
            }

            ExpandableCopyableBlock(
                label = "Decoded ASN.1",
                fullValue = ext.decodedValue,
                collapsedMaxLines = 8,
                onCopy = { onCopy("${ext.label} (Decoded)", ext.decodedValue) },
            )

            if (ext.fullHex.isNotEmpty()) {
                ExpandableCopyableBlock(
                    label = "Raw Hex (${ext.fullHex.length / 2} bytes)",
                    fullValue = ext.fullHex,
                    collapsedMaxLines = 2,
                    onCopy = { onCopy("${ext.label} (Hex)", ext.fullHex) },
                )
            }
        }
    }
}

// ── Reusable UI Helper Composables ────────────────────────────────────────

/**
 * Collapsible Material 3 section card.
 * Only the header row toggles expansion so body text can be freely selected/copied.
 */
@Composable
private fun ExpandableSectionCard(
    title: String,
    @DrawableRes iconRes: Int,
    expandAllEpoch: Int,
    expandAllTarget: Boolean,
    content: @Composable () -> Unit,
) {
    var expanded by rememberSaveable(title) { mutableStateOf(true) }

    LaunchedEffect(expandAllEpoch) {
        if (expandAllEpoch > 0) {
            expanded = expandAllTarget
        }
    }

    val chevronRotation by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        label = "SectionChevron",
    )

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .animateContentSize(animationSpec = tween(250)),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
        ),
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { expanded = !expanded }
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    painter = painterResource(iconRes),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier
                        .padding(end = 12.dp)
                        .size(22.dp),
                )
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    painter = painterResource(R.drawable.ic_expand_more),
                    contentDescription = stringResource(
                        if (expanded) R.string.action_collapse_section else R.string.action_expand_section,
                        title,
                    ),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier
                        .size(22.dp)
                        .rotate(chevronRotation),
                )
            }

            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                ) {
                    content()
                }
            }
        }
    }
}

@Composable
private fun SimpleDetailRow(label: String, value: String) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.primary,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = FontFamily.Monospace,
        )
    }
}

@Composable
private fun CopyableDetailRow(
    label: String,
    value: String,
    onCopy: () -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.weight(1f),
            )
            CopyIconButton(label = label, onClick = onCopy)
        }
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
        )
    }
}

@Composable
private fun ExpandableCopyableBlock(
    label: String,
    fullValue: String,
    collapsedMaxLines: Int,
    onCopy: () -> Unit,
) {
    var showFull by rememberSaveable(label, fullValue.hashCode()) { mutableStateOf(false) }
    var isOverflowing by remember(fullValue) { mutableStateOf(false) }

    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.tertiary,
                modifier = Modifier.weight(1f),
            )
            CopyIconButton(label = label, onClick = onCopy)
        }
        Text(
            text = fullValue,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            maxLines = if (showFull) Int.MAX_VALUE else collapsedMaxLines,
            overflow = TextOverflow.Ellipsis,
            onTextLayout = { result ->
                if (!showFull) {
                    isOverflowing = result.hasVisualOverflow
                }
            },
        )
        if (isOverflowing || showFull) {
            TextButton(
                onClick = { showFull = !showFull },
                contentPadding = PaddingValues(horizontal = 4.dp, vertical = 0.dp),
            ) {
                Text(
                    text = stringResource(if (showFull) R.string.action_show_less else R.string.action_show_more),
                    style = MaterialTheme.typography.labelSmall,
                )
            }
        }
    }
}

@Composable
private fun CopyIconButton(
    label: String,
    onClick: () -> Unit,
) {
    IconButton(
        onClick = onClick,
        modifier = Modifier.size(32.dp),
    ) {
        Icon(
            painter = painterResource(R.drawable.ic_copy),
            contentDescription = stringResource(R.string.action_copy_field, label),
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(18.dp),
        )
    }
}

private fun formatInstantDual(instant: Instant): String {
    return "${UTC_FORMATTER.format(instant)}\n(${LOCAL_FORMATTER.format(instant)})"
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
        clipboard?.setPrimaryClip(ClipData.newPlainText(label, text))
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
