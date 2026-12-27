package io.github.mobilutils.cert_eku_oid_viewer.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.mobilutils.cert_eku_oid_viewer.R
import io.github.mobilutils.cert_eku_oid_viewer.model.ParsedCertificate
import io.github.mobilutils.cert_eku_oid_viewer.model.ValidityStatus
import io.github.mobilutils.cert_eku_oid_viewer.parser.CertParser
import kotlin.math.abs

internal const val SEC_IDENTITY = "identity"
internal const val SEC_VALIDITY = "validity"
internal const val SEC_CRYPTO = "crypto"
internal const val SEC_STD_EXT = "std_ext"
internal const val SEC_ALL_EXT = "all_ext"
internal const val SEC_RAW = "raw"

/**
 * Scrollable certificate inspection pane coordinating chain selection, summary header,
 * live field/OID/PEN search filtering, and collapsible detail sections.
 */
@Composable
internal fun CertificateDetailView(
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

    val filteredSubjectAttrs = remember(parsed.subjectAttributes, trimmedQuery) {
        filterRdnAttributes(parsed.subjectAttributes, trimmedQuery)
    }
    val filteredIssuerAttrs = remember(parsed.issuerAttributes, trimmedQuery) {
        filterRdnAttributes(parsed.issuerAttributes, trimmedQuery)
    }
    val filteredSans = remember(parsed.subjectAlternativeNames, trimmedQuery) {
        filterAlternativeNames(parsed.subjectAlternativeNames, trimmedQuery)
    }
    val filteredIans = remember(parsed.issuerAlternativeNames, trimmedQuery) {
        filterAlternativeNames(parsed.issuerAlternativeNames, trimmedQuery)
    }

    val matchSubjectDn = matchesDetailField("Subject DN (RFC 2253)", parsed.subject, trimmedQuery)
    val matchIssuerDn = matchesDetailField("Issuer DN", parsed.issuer, trimmedQuery)
    val matchSerialHex = matchesDetailField("Serial Number (Hex)", parsed.serialNumberHex, trimmedQuery)
    val matchSerialDec = matchesDetailField("Serial Number (Decimal)", parsed.serialNumberDecimal, trimmedQuery)

    val showIdentity = trimmedQuery.isEmpty() ||
        filteredSubjectAttrs.isNotEmpty() ||
        filteredIssuerAttrs.isNotEmpty() ||
        filteredSans.isNotEmpty() ||
        filteredIans.isNotEmpty() ||
        matchSubjectDn ||
        matchIssuerDn ||
        matchSerialHex ||
        matchSerialDec

    val statusStyle = validityBadgeStyle(parsed.validityStatus)
    val chainLinkText = chainLinkMatch?.let { matched ->
        stringResource(if (matched) R.string.chain_link_verified else R.string.chain_link_mismatch)
    }
    val remainingText = when (parsed.validityStatus) {
        ValidityStatus.VALID -> {
            val days = parsed.daysUntilExpiry.toInt()
            pluralStringResource(R.plurals.validity_days_remaining, days, days)
        }
        ValidityStatus.EXPIRING_SOON -> {
            val days = parsed.daysUntilExpiry.toInt()
            if (days == 0) {
                stringResource(R.string.validity_expires_today)
            } else {
                pluralStringResource(R.plurals.validity_expires_in_days, days, days)
            }
        }
        ValidityStatus.EXPIRED -> {
            val days = abs(parsed.daysUntilExpiry).toInt()
            if (days == 0) {
                stringResource(R.string.validity_expired_today)
            } else {
                pluralStringResource(R.plurals.validity_expired_days_ago, days, days)
            }
        }
        ValidityStatus.NOT_YET_VALID -> {
            val days = parsed.daysUntilValid.toInt()
            pluralStringResource(R.plurals.validity_valid_in_days, days, days)
        }
        ValidityStatus.INVALID_WINDOW -> stringResource(R.string.validity_invalid_window)
    }

    val allValidityRows = remember(parsed, chainLinkText, remainingText, statusStyle.textColor) {
        buildValidityRows(parsed, chainLinkText, remainingText, statusStyle.textColor)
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

    val allCryptoRows = remember(parsed) { buildCryptoRows(parsed) }
    val filteredCryptoRows = remember(allCryptoRows, trimmedQuery) {
        allCryptoRows.filter { it.matches(trimmedQuery) }
    }
    val showCrypto = trimmedQuery.isEmpty() || filteredCryptoRows.isNotEmpty()

    val filteredStdExtensions = remember(parsed.standardExtensions, trimmedQuery) {
        filterStandardExtensions(parsed.standardExtensions, trimmedQuery)
    }
    val filteredAllExtensions = remember(parsed.allExtensions, trimmedQuery) {
        filterAllExtensions(parsed.allExtensions, trimmedQuery)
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
