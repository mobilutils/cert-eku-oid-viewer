package io.github.mobilutils.cert_eku_oid_viewer.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.DisableSelection
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.mobilutils.cert_eku_oid_viewer.R
import io.github.mobilutils.cert_eku_oid_viewer.model.ExtensionEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.StandardExtensionEntry
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.MonoBody
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.MonoMicro

/**
 * Standard Extensions and All Extensions (decoded ASN.1 + raw hex dump) section composables.
 */
@Composable
internal fun StandardExtensionsContent(
    extensions: List<StandardExtensionEntry>,
    onCopy: (String, String) -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        extensions.forEachIndexed { index, ext ->
            if (index > 0) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
            }
            CopyableDetailRow(
                label = ext.label,
                value = ext.value,
                uppercaseLabel = false,
                labelStyle = MaterialTheme.typography.titleSmall,
                labelColor = MaterialTheme.colorScheme.onSurface,
                valueTopPadding = 3.dp,
                verticalPadding = 7.dp,
                headerBadges = {
                    if (ext.critical) {
                        StatusPill(
                            text = stringResource(R.string.badge_critical),
                            containerColor = MaterialTheme.colorScheme.errorContainer,
                            contentColor = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                },
                subtitleOid = ext.oid,
                onCopy = { onCopy(ext.label, ext.value) },
            )
        }
    }
}

@Composable
internal fun AllExtensionsContent(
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
                        ExpandableTextToggle(
                            expanded = showFullDecoded,
                            onToggle = { showFullDecoded = !showFullDecoded },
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
