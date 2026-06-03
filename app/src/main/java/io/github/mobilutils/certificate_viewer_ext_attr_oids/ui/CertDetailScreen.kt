package io.github.mobilutils.certificate_viewer_ext_attr_oids.ui

import android.content.ClipData
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.layout.Spacer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.ChevronLeft
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.SuggestionChip
import androidx.compose.material3.SuggestionChipDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.ExtensionEntry
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.ParsedCertificate
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.StandardExtensionEntry
import io.github.mobilutils.certificate_viewer_ext_attr_oids.parser.CertParser
import io.github.mobilutils.certificate_viewer_ext_attr_oids.viewmodel.CertViewState
import io.github.mobilutils.certificate_viewer_ext_attr_oids.viewmodel.CertViewModel
import kotlinx.coroutines.launch

/**
 * Main certificate detail screen.
 *
 * Displays certificate information in collapsible Material 3 cards.
 * Supports dark/light themes automatically via MaterialTheme.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CertDetailScreen(
    viewModel: CertViewModel,
    onNavigateBack: () -> Unit = {}
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    // Show snackbar on error (non-cancellation)
    LaunchedEffect(state) {
        if (state is CertViewState.Error) {
            val error = (state as CertViewState.Error)
            if (!error.isUserCancellation) {
                snackbarHostState.showSnackbar(
                    message = error.message,
                    duration = SnackbarDuration.Long
                )
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "Certificate Viewer",
                        style = MaterialTheme.typography.headlineSmall
                    )
                },
                navigationIcon = {
                    IconButton(onClick = onNavigateBack) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Default.ArrowBack,
                            contentDescription = "Back"
                        )
                    }
                },
                actions = {
                    AnimatedContent(state, label = "State change") { currentState ->
                        if (currentState is CertViewState.Success) {
                            IconButton(onClick = {
                                viewModel.selectCertificate(context as android.app.Activity)
                            }) {
                                Icon(
                                    imageVector = Icons.Default.Refresh,
                                    contentDescription = "Select another certificate"
                                )
                            }
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    titleContentColor = MaterialTheme.colorScheme.onPrimaryContainer
                )
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            AnimatedContent(state, label = "Certificate state transition") { currentState ->
                when (currentState) {
                    is CertViewState.Idle -> IdleView(
                        onSelectCertificate = {
                            viewModel.selectCertificate(context as android.app.Activity)
                        }
                    )
                    is CertViewState.Loading -> LoadingView()
                    is CertViewState.Error -> ErrorView(
                        message = currentState.message,
                        isUserCancellation = currentState.isUserCancellation,
                        onRetry = { viewModel.retry() }
                    )
                    is CertViewState.Success -> CertificateDetailView(
                        parsed = currentState.parsed,
                        clipboard = clipboard,
                        onCopyFingerprint = { fingerprint ->
                            copyToClipboard(clipboard, "Fingerprint", fingerprint, snackbarHostState, scope)
                        },
                        onCopyPem = { pem ->
                            copyToClipboard(clipboard, "PEM", pem, snackbarHostState, scope)
                        },
                        onCopyDer = { der ->
                            copyToClipboard(clipboard, "DER Hex", der, snackbarHostState, scope)
                        }
                    )
                }
            }
        }
    }
}

// ── State view composables ────────────────────────────────────────────────

@Composable
private fun IdleView(onSelectCertificate: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Icon(
            imageVector = Icons.Default.Security,
            contentDescription = null,
            modifier = Modifier.padding(bottom = 16.dp).size(64.dp),
            tint = MaterialTheme.colorScheme.primary
        )
        Text(
            text = "Certificate Viewer",
            style = MaterialTheme.typography.headlineMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
        Text(
            text = "Select a certificate to view its details",
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 8.dp, bottom = 24.dp)
        )
        androidx.compose.material3.Button(
            onClick = onSelectCertificate,
            modifier = Modifier.fillMaxWidth()
        ) {
            Icon(
                imageVector = Icons.Default.Security,
                contentDescription = null,
                modifier = Modifier.padding(end = 8.dp)
            )
            Text("Select Certificate")
        }
    }
}

@Composable
private fun LoadingView() {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        CircularProgressIndicator(
            modifier = Modifier.padding(bottom = 16.dp)
        )
        Text(
            text = "Loading certificate...",
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun ErrorView(
    message: String,
    isUserCancellation: Boolean,
    onRetry: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Icon(
            imageVector = Icons.Default.Error,
            contentDescription = null,
            modifier = Modifier.padding(bottom = 16.dp).size(48.dp),
            tint = MaterialTheme.colorScheme.error
        )
        Text(
            text = if (isUserCancellation) "Selection Cancelled" else "Error",
            style = MaterialTheme.typography.headlineSmall,
            color = MaterialTheme.colorScheme.onSurface
        )
        Text(
            text = message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 8.dp, bottom = 24.dp)
        )
        if (!isUserCancellation) {
            androidx.compose.material3.OutlinedButton(
                onClick = onRetry,
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(
                    imageVector = Icons.Default.Refresh,
                    contentDescription = null,
                    modifier = Modifier.padding(end = 8.dp)
                )
                Text("Retry")
            }
        }
    }
}

// ── Certificate detail view ───────────────────────────────────────────────

@Composable
private fun CertificateDetailView(
    parsed: ParsedCertificate,
    clipboard: androidx.compose.ui.platform.ClipboardManager,
    onCopyFingerprint: (String) -> Unit,
    onCopyPem: (String) -> Unit,
    onCopyDer: (String) -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // ── Identity section ──────────────────────────────────────
        item {
            ExpandableSectionCard(
                title = "Identity",
                icon = Icons.Default.Security
            ) {
                IdentityContent(parsed)
            }
        }

        // ── Validity section ──────────────────────────────────────
        item {
            ExpandableSectionCard(
                title = "Validity",
                icon = Icons.Default.Security
            ) {
                ValidityContent(parsed)
            }
        }

        // ── Cryptography section ──────────────────────────────────
        item {
            ExpandableSectionCard(
                title = "Cryptography",
                icon = Icons.Default.Security
            ) {
                CryptoContent(
                    parsed,
                    onCopyFingerprint = onCopyFingerprint,
                    onCopyPem = onCopyPem,
                    onCopyDer = onCopyDer
                )
            }
        }

        // ── Key Usage section ─────────────────────────────────────
        if (parsed.standardExtensions.isNotEmpty()) {
            item {
                ExpandableSectionCard(
                    title = "Key Usage",
                    icon = Icons.Default.Security
                ) {
                    UsageContent(parsed)
                }
            }
        }

        // ── All Extensions section ────────────────────────────────
        if (parsed.allExtensions.isNotEmpty()) {
            item {
                ExpandableSectionCard(
                    title = "Extensions (${parsed.allExtensions.size})",
                    icon = Icons.Default.Security
                ) {
                    ExtensionsContent(parsed.allExtensions)
                }
            }
        }
    }
}

// ── Section content composables ───────────────────────────────────────────

@Composable
private fun IdentityContent(parsed: ParsedCertificate) {
    Column(modifier = Modifier.fillMaxWidth()) {
        DetailRow("Subject", parsed.subject)
        DetailRow("Issuer", parsed.issuer)
        DetailRow("Serial Number", parsed.serialNumber)
        if (parsed.subjectAlternativeNames.isNotEmpty()) {
            Text(
                text = "Subject Alternative Names:",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.padding(top = 8.dp, bottom = 4.dp)
            )
            parsed.subjectAlternativeNames.forEach { san ->
                Text(
                    text = "      ${san.type}: ${san.value}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
    }
}

@Composable
private fun ValidityContent(parsed: ParsedCertificate) {
    Column(modifier = Modifier.fillMaxWidth()) {
        DetailRow("Not Before", parsed.notBefore.toString())
        DetailRow("Not After", parsed.notAfter.toString())

        val expiryText = when {
            parsed.daysUntilExpiry < 0 -> "Expired ${kotlin.math.abs(parsed.daysUntilExpiry)} days ago"
            parsed.daysUntilExpiry == 0L -> "Expires today"
            parsed.daysUntilExpiry <= 30 -> "Expires in ${parsed.daysUntilExpiry} days \u26A0\uFE0F"
            else -> "Expires in ${parsed.daysUntilExpiry} days"
        }
        Text(
            text = "Days Until Expiry: $expiryText",
            style = MaterialTheme.typography.bodyMedium,
            color = if (parsed.daysUntilExpiry <= 30) MaterialTheme.colorScheme.error
                else MaterialTheme.colorScheme.onSurface
        )

        if (parsed.isSelfSigned) {
            Text(
                text = "\u2713 Self-signed certificate",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.tertiary
            )
        }

        Text(
            text = "Chain Length: ${parsed.chainLength}",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun CryptoContent(
    parsed: ParsedCertificate,
    onCopyFingerprint: (String) -> Unit,
    onCopyPem: (String) -> Unit,
    onCopyDer: (String) -> Unit
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        DetailRow("Public Key Algorithm", parsed.publicKeyAlgorithm)
        DetailRow("Public Key Size", "${parsed.publicKeySize} bits")
        DetailRow("Signature Algorithm", parsed.signatureAlgorithm)

        // Fingerprint with copy button
        RowWithCopyButton(
            label = "SHA-256 Fingerprint",
            value = parsed.sha256Fingerprint,
            onCopy = { onCopyFingerprint(parsed.sha256Fingerprint) }
        )

        // PEM with copy button
        if (!parsed.rawPem.isNullOrEmpty()) {
            RowWithCopyButton(
                label = "PEM (Certificate)",
                value = parsed.rawPem,
                onCopy = { onCopyPem(parsed.rawPem!!) }
            )
        }

        // DER hex with copy button (truncated display)
        val derDisplay = parsed.rawDerHex.take(128) +
            if (parsed.rawDerHex.length > 128) "..." else ""
        RowWithCopyButton(
            label = "DER (Hex, first 64 bytes)",
            value = derDisplay,
            onCopy = { onCopyDer(parsed.rawDerHex) }
        )
    }
}

@Composable
private fun UsageContent(parsed: ParsedCertificate) {
    Column(modifier = Modifier.fillMaxWidth()) {
        parsed.standardExtensions.forEach { ext ->
            Text(
                text = ext.label,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.padding(top = 8.dp, bottom = 2.dp)
            )
            Text(
                text = ext.value,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
            if (ext.critical) {
                Text(
                    text = "      \u26A0 Critical",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }
    }
}

@Composable
private fun ExtensionsContent(extensions: List<ExtensionEntry>) {
    Column(modifier = Modifier.fillMaxWidth()) {
        extensions.forEach { ext ->
            ExtensionRow(ext)
        }
    }
}

// ── UI helper composables ─────────────────────────────────────────────────

/**
 * A collapsible card section with a title and content.
 */
@Composable
private fun ExpandableSectionCard(
    title: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    content: @Composable () -> Unit
) {
    var expanded by remember { mutableStateOf(true) }
    val interactionSource = remember { MutableInteractionSource() }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .animateContentSize(animationSpec = tween(300)),
        interactionSource = interactionSource,
        onClick = { expanded = !expanded },
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant
        )
    ) {
        Column {
            // Header (clickable to toggle)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = { expanded = !expanded }, interactionSource = interactionSource, indication = null)
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(end = 12.dp).size(24.dp)
                )
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(modifier = Modifier.weight(1f))
                Icon(
                    imageVector = if (expanded) Icons.Default.ChevronLeft else Icons.Default.ChevronRight,
                    contentDescription = if (expanded) "Collapse" else "Expand",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp)
                )
            }

            // Content (animated expand/collapse)
            AnimatedContent(expanded, label = "Expand/collapse") { isExpanded ->
                if (isExpanded) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp)
                            .padding(top = 4.dp, bottom = 12.dp)
                    ) {
                        content()
                    }
                }
            }
        }
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.primary
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
            fontFamily = FontFamily.Monospace,
            maxLines = 4,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun ExtensionRow(ext: ExtensionEntry) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp)
        ) {
            // OID row
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = CertParser.getOidLabel(ext.oid),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Medium
                )
                Spacer(modifier = Modifier.weight(1f))
                if (ext.critical) {
                    SuggestionChip(
                        onClick = { },
                        modifier = Modifier.padding(end = 8.dp),
                        label = {
                            Text("Critical", style = MaterialTheme.typography.labelSmall)
                        },
                        colors = SuggestionChipDefaults.suggestionChipColors(
                            containerColor = MaterialTheme.colorScheme.errorContainer,
                            labelColor = MaterialTheme.colorScheme.onErrorContainer
                        )
                    )
                }
            }

            // OID value
            Text(
                text = ext.oid,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.padding(top = 2.dp)
            )

            // Decoded value
            Text(
                text = "Decoded:",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.tertiary,
                modifier = Modifier.padding(top = 8.dp, bottom = 2.dp)
            )
            Text(
                text = ext.decodedValue,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
                fontFamily = FontFamily.Monospace,
                maxLines = 10,
                overflow = TextOverflow.Ellipsis
            )

            // Hex fallback
            if (ext.hexFallback.isNotEmpty()) {
                Text(
                    text = "Hex:",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.tertiary,
                    modifier = Modifier.padding(top = 8.dp, bottom = 2.dp)
                )
                Text(
                    text = ext.hexFallback,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

/**
 * A row with a label and a copy button.
 */
@Composable
private fun RowWithCopyButton(
    label: String,
    value: String,
    onCopy: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary
            )
            IconButton(
                onClick = onCopy,
                modifier = Modifier.padding(start = 8.dp)
            ) {
                Icon(
                    imageVector = Icons.Default.ContentCopy,
                    contentDescription = "Copy $label",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp)
                )
            }
        }
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
            fontFamily = FontFamily.Monospace,
            maxLines = 4,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * Copy text to clipboard with snackbar feedback.
 */
private fun copyToClipboard(
    clipboard: androidx.compose.ui.platform.ClipboardManager,
    label: String,
    text: String,
    snackbarHostState: SnackbarHostState,
    scope: kotlinx.coroutines.CoroutineScope
) {
    try {
        clipboard.setText(androidx.compose.ui.text.AnnotatedString(text))
        scope.launch {
            snackbarHostState.showSnackbar(
                message = "$label copied to clipboard",
                duration = SnackbarDuration.Short
            )
        }
    } catch (e: Exception) {
        scope.launch {
            snackbarHostState.showSnackbar(
                message = "Failed to copy: ${e.message}",
                duration = SnackbarDuration.Short
            )
        }
    }
}
