package io.github.mobilutils.cert_eku_oid_viewer.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.DisableSelection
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.mobilutils.cert_eku_oid_viewer.R
import io.github.mobilutils.cert_eku_oid_viewer.model.AlternativeNameEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.ParsedCertificate
import io.github.mobilutils.cert_eku_oid_viewer.model.RdnAttribute
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.MonoMicro

/**
 * Core certificate inspection section composables: Identity (RDNs, DNs, Serial, SAN/IAN),
 * Validity & Chain Metadata, Cryptography & Fingerprints, and Raw PEM / DER Hex blocks.
 */
@Composable
internal fun IdentityContent(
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
    CopyableDetailRow(
        label = header,
        value = attr.value,
        headerBadges = {
            if (attr.isPrivateEnterprise && attr.enterprisePen != null) {
                StatusPill(
                    text = stringResource(R.string.badge_private_oid, attr.enterprisePen),
                    containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                    contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                )
            }
        },
        footerOid = attr.oid.takeIf { attr.shortName == null || attr.isPrivateEnterprise },
        onCopy = { onCopy(header, attr.value) },
    )
}

@Composable
private fun AlternativeNameRow(
    entry: AlternativeNameEntry,
    onCopy: (String, String) -> Unit,
) {
    CopyableDetailRow(
        label = entry.typeLabel,
        value = entry.value,
        headerBadges = {
            if (entry.isPrivateEnterprise && entry.enterprisePen != null) {
                StatusPill(
                    text = stringResource(R.string.badge_private_oid, entry.enterprisePen),
                    containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                    contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                )
            }
        },
        footerOid = entry.oid,
        onCopy = { onCopy(entry.typeLabel, entry.value) },
    )
}

@Composable
internal fun ValidityContent(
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
internal fun CryptoContent(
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
internal fun RawContent(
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
                    ExpandableTextToggle(
                        expanded = showAll,
                        onToggle = { showAll = !showAll },
                    )
                }
                Spacer(modifier = Modifier.weight(1f))
                Text(
                    text = stringResource(R.string.action_copy_short),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier
                        .heightIn(min = 48.dp)
                        .clickable(role = Role.Button) { onCopy(copyLabel, text) }
                        .wrapContentHeight(Alignment.CenterVertically),
                )
            }
        }
    }
}
