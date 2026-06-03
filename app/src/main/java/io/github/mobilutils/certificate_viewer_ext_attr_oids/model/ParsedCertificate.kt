package io.github.mobilutils.certificate_viewer_ext_attr_oids.model

/**
 * Data classes representing parsed certificate information.
 * These are pure data — no Android dependencies.
 */

/**
 * Complete parsed certificate result returned by [CertParser].
 */
data class ParsedCertificate(
    val subject: String,
    val issuer: String,
    val serialNumber: String,
    val subjectAlternativeNames: List<AlternativeNameEntry>,
    val notBefore: java.util.Date,
    val notAfter: java.util.Date,
    val daysUntilExpiry: Long,
    val publicKeyAlgorithm: String,
    val publicKeySize: Int,
    val signatureAlgorithm: String,
    val sha256Fingerprint: String,
    val isSelfSigned: Boolean,
    val chainLength: Int,
    val standardExtensions: List<StandardExtensionEntry>,
    val allExtensions: List<ExtensionEntry>,
    val rawPem: String?,
    val rawDerHex: String,
)

/**
 * A single Subject/Authority Alternative Name entry.
 */
data class AlternativeNameEntry(
    val type: Int,
    val value: String,
)

/**
 * A standard X.509 extension that we have a dedicated decoder for.
 */
data class StandardExtensionEntry(
    val oid: String,
    val critical: Boolean,
    val label: String,
    val value: String,
)

/**
 * A generic extension entry — either decoded or shown as hex.
 */
data class ExtensionEntry(
    val oid: String,
    val critical: Boolean,
    val decodedValue: String,
    val hexFallback: String,
)
