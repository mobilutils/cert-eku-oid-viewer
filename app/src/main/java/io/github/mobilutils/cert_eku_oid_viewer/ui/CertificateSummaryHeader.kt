package io.github.mobilutils.cert_eku_oid_viewer.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.DisableSelection
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.mobilutils.cert_eku_oid_viewer.R
import io.github.mobilutils.cert_eku_oid_viewer.model.CertificateSource
import io.github.mobilutils.cert_eku_oid_viewer.model.ChainRole
import io.github.mobilutils.cert_eku_oid_viewer.model.ParsedCertificate
import io.github.mobilutils.cert_eku_oid_viewer.model.ValidityStatus
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.LocalSemanticColors
import kotlin.math.abs

/**
 * Horizontal certificate chain selector bar and SKI/AKI linkage status row.
 */
@Composable
internal fun ChainSelectorBar(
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

/**
 * Top summary card displaying primary certificate name, validity badge, issuer summary,
 * source/key metadata chips, and interactive Private Enterprise OID filter pill.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun CertificateSummaryHeader(
    parsed: ParsedCertificate,
    chainLinkMatch: Boolean?,
    isPenFilterActive: Boolean,
    onTogglePenFilter: () -> Unit,
) {
    val badgeStyle = validityBadgeStyle(
        status = parsed.validityStatus,
        warnOnChainMismatch = chainLinkMatch == false,
    )
    val statusLabel = when (parsed.validityStatus) {
        ValidityStatus.VALID,
        ValidityStatus.EXPIRING_SOON,
        -> "${badgeStyle.label.uppercase()} · ${parsed.daysUntilExpiry}D"
        ValidityStatus.EXPIRED -> if (parsed.daysUntilExpiry == 0L) {
            "${badgeStyle.label.uppercase()} · <24H"
        } else {
            "${badgeStyle.label.uppercase()} · ${abs(parsed.daysUntilExpiry)}D AGO"
        }
        ValidityStatus.NOT_YET_VALID -> "${badgeStyle.label.uppercase()} · IN ${parsed.daysUntilValid}D"
        ValidityStatus.INVALID_WINDOW -> badgeStyle.label.uppercase()
    }
    val statusBg = badgeStyle.containerColor
    val statusFg = badgeStyle.contentColor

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
