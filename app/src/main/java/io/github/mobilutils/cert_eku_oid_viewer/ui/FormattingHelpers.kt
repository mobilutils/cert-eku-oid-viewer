package io.github.mobilutils.cert_eku_oid_viewer.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHostState
import androidx.compose.ui.graphics.Color
import io.github.mobilutils.cert_eku_oid_viewer.R
import io.github.mobilutils.cert_eku_oid_viewer.model.AlternativeNameEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.ExtensionEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.ParsedCertificate
import io.github.mobilutils.cert_eku_oid_viewer.model.RdnAttribute
import io.github.mobilutils.cert_eku_oid_viewer.model.StandardExtensionEntry
import io.github.mobilutils.cert_eku_oid_viewer.parser.X500NameDisplayHelper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

internal const val PEN_FILTER_TOKEN = "PEN #"

private val UTC_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC)

private val LOCAL_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm z")

/**
 * Searchable key-value row model for Validity and Cryptography detail sections.
 */
internal data class SearchableFieldRow(
    val label: String,
    val value: String,
    val mono: Boolean = true,
    val valueColor: Color = Color.Unspecified,
    val copyLabel: String? = null,
) {
    fun matches(query: String): Boolean =
        matchesDetailField(label, value, query)
}

internal fun matchesDetailField(
    label: String,
    value: String,
    trimmedQuery: String,
): Boolean =
    trimmedQuery.isEmpty() ||
        label.contains(trimmedQuery, ignoreCase = true) ||
        value.contains(trimmedQuery, ignoreCase = true)

internal fun filterRdnAttributes(
    attributes: List<RdnAttribute>,
    trimmedQuery: String,
): List<RdnAttribute> {
    if (trimmedQuery.isEmpty()) return attributes
    return attributes.filter { attr ->
        attr.oid.contains(trimmedQuery, ignoreCase = true) ||
            attr.label.contains(trimmedQuery, ignoreCase = true) ||
            (attr.shortName?.contains(trimmedQuery, ignoreCase = true) == true) ||
            attr.value.contains(trimmedQuery, ignoreCase = true) ||
            penSearchTag(attr.isPrivateEnterprise, attr.enterprisePen).contains(trimmedQuery, ignoreCase = true)
    }
}

internal fun filterAlternativeNames(
    entries: List<AlternativeNameEntry>,
    trimmedQuery: String,
): List<AlternativeNameEntry> {
    if (trimmedQuery.isEmpty()) return entries
    return entries.filter { entry ->
        entry.typeLabel.contains(trimmedQuery, ignoreCase = true) ||
            entry.value.contains(trimmedQuery, ignoreCase = true) ||
            (entry.oid?.contains(trimmedQuery, ignoreCase = true) == true) ||
            (entry.oidLabel?.contains(trimmedQuery, ignoreCase = true) == true) ||
            penSearchTag(entry.isPrivateEnterprise, entry.enterprisePen).contains(trimmedQuery, ignoreCase = true)
    }
}

internal fun filterStandardExtensions(
    extensions: List<StandardExtensionEntry>,
    trimmedQuery: String,
): List<StandardExtensionEntry> {
    if (trimmedQuery.isEmpty()) return extensions
    return extensions.filter { ext ->
        ext.oid.contains(trimmedQuery, ignoreCase = true) ||
            ext.label.contains(trimmedQuery, ignoreCase = true) ||
            ext.value.contains(trimmedQuery, ignoreCase = true) ||
            (ext.critical && "critical".contains(trimmedQuery, ignoreCase = true))
    }
}

internal fun filterAllExtensions(
    extensions: List<ExtensionEntry>,
    trimmedQuery: String,
): List<ExtensionEntry> {
    if (trimmedQuery.isEmpty()) return extensions
    return extensions.filter { ext ->
        ext.oid.contains(trimmedQuery, ignoreCase = true) ||
            ext.label.contains(trimmedQuery, ignoreCase = true) ||
            ext.decodedValue.contains(trimmedQuery, ignoreCase = true) ||
            ext.fullHex.contains(trimmedQuery, ignoreCase = true) ||
            (ext.critical && "critical".contains(trimmedQuery, ignoreCase = true)) ||
            penSearchTag(ext.isPrivateEnterprise, ext.enterprisePen).contains(trimmedQuery, ignoreCase = true)
    }
}

internal fun buildValidityRows(
    parsed: ParsedCertificate,
    chainLinkText: String?,
    remainingText: String,
    remainingColor: Color = Color.Unspecified,
    zoneId: ZoneId = ZoneId.systemDefault(),
): List<SearchableFieldRow> = buildList {
    add(SearchableFieldRow("Not Before", formatInstantDual(parsed.notBefore, zoneId), mono = true))
    add(SearchableFieldRow("Not After", formatInstantDual(parsed.notAfter, zoneId), mono = true))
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

internal fun buildCryptoRows(parsed: ParsedCertificate): List<SearchableFieldRow> = buildList {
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

internal fun formatIssuerSummary(parsed: ParsedCertificate): String =
    X500NameDisplayHelper.formatDisplayName(
        attributes = parsed.issuerAttributes,
        fallback = parsed.issuer,
        combineCnAndOrg = true,
    )

internal fun penSearchTag(isPrivate: Boolean, pen: String?): String =
    if (isPrivate) "Private OID PEN #${pen.orEmpty()}" else ""

internal fun formatInstantDual(
    instant: Instant,
    zoneId: ZoneId = ZoneId.systemDefault(),
): String {
    val localFormatter = LOCAL_FORMATTER.withZone(zoneId)
    return "${UTC_FORMATTER.format(instant)}\n(${localFormatter.format(instant)})"
}

internal fun copyTextToClipboard(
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
