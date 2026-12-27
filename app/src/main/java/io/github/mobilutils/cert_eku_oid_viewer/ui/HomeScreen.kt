package io.github.mobilutils.cert_eku_oid_viewer.ui

import android.os.UserHandle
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
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.mobilutils.cert_eku_oid_viewer.R
import io.github.mobilutils.cert_eku_oid_viewer.data.EnterpriseProfileState
import io.github.mobilutils.cert_eku_oid_viewer.data.ProfileMode
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.MonoBody

/**
 * Home / Idle view with KeyChain and Trusted CA entry points, enterprise profile context banner,
 * MDM preconfigured alias chips, and advanced KeyChain query parameters.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun IdleView(
    profileState: EnterpriseProfileState,
    onSelectKeyChainCert: (KeyChainPickerHints) -> Unit,
    onFetchAliasDirect: (String) -> Unit,
    onOpenCaSheet: () -> Unit,
    onSwitchProfile: (UserHandle) -> Unit,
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

    val defaultHints = KeyChainPickerHints.fromManagedConfig(profileState.managedConfig)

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
    onSwitchProfile: (UserHandle) -> Unit,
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
