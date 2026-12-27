package io.github.mobilutils.cert_eku_oid_viewer.model

import java.time.Instant

/**
 * Where a parsed certificate was loaded from on the device.
 */
enum class CertificateSource {
    KEYCHAIN,
    CA_USER_OR_MDM,
    CA_SYSTEM,
}

/**
 * Position/role of a certificate inside an X.509 certificate chain.
 */
enum class ChainRole {
    SINGLE,
    LEAF,
    INTERMEDIATE_CA,
    ROOT_CA,
    OTHER,
}

/**
 * Exact validity status evaluated against [Instant.now].
 */
enum class ValidityStatus {
    VALID,
    EXPIRING_SOON,
    EXPIRED,
    NOT_YET_VALID,
    INVALID_WINDOW,
}

/**
 * A single Relative Distinguished Name (RDN) attribute from Subject or Issuer DN.
 * Captures both standard X.500 attributes (CN, O, OU, DC, UID) and private company OIDs.
 */
data class RdnAttribute(
    val oid: String,
    val shortName: String?,
    val label: String,
    val value: String,
    val isPrivateEnterprise: Boolean = false,
    val enterprisePen: String? = null,
)

/**
 * A decoded Subject or Issuer Alternative Name entry.
 */
data class AlternativeNameEntry(
    val tagNo: Int,
    val typeLabel: String,
    val value: String,
    val oid: String? = null,
    val oidLabel: String? = null,
    val isPrivateEnterprise: Boolean = false,
    val enterprisePen: String? = null,
)

/**
 * A standard X.509 or enterprise extension with a dedicated human-readable decoder.
 */
data class StandardExtensionEntry(
    val oid: String,
    val critical: Boolean,
    val label: String,
    val value: String,
)

/**
 * A raw + generically decoded X.509 extension entry (covers standard, MDM, and private company OIDs).
 */
data class ExtensionEntry(
    val oid: String,
    val label: String,
    val critical: Boolean,
    val isPrivateEnterprise: Boolean = false,
    val enterprisePen: String? = null,
    val decodedValue: String,
    val fullHex: String,
)

/**
 * Complete parsed certificate model returned by [io.github.mobilutils.cert_eku_oid_viewer.parser.CertParser].
 * Pure JVM Kotlin — no Android dependencies for straightforward unit testing.
 */
data class ParsedCertificate(
    val version: Int,
    val primaryName: String,
    val subject: String,
    val subjectAttributes: List<RdnAttribute>,
    val issuer: String,
    val issuerAttributes: List<RdnAttribute>,
    val serialNumberHex: String,
    val serialNumberDecimal: String,
    val subjectAlternativeNames: List<AlternativeNameEntry>,
    val issuerAlternativeNames: List<AlternativeNameEntry>,
    val notBefore: Instant,
    val notAfter: Instant,
    val validityStatus: ValidityStatus,
    val daysUntilExpiry: Long,
    val daysUntilValid: Long,
    val publicKeyAlgorithm: String,
    val publicKeyCurveOrDetail: String?,
    val publicKeySize: Int?,
    val signatureAlgorithm: String,
    val sha256Fingerprint: String,
    val sha1Fingerprint: String,
    val subjectKeyIdentifier: String?,
    val authorityKeyIdentifier: String?,
    val isSelfIssued: Boolean,
    val isSelfSigned: Boolean,
    val chainIndex: Int,
    val chainLength: Int,
    val chainRole: ChainRole,
    val source: CertificateSource,
    val alias: String?,
    val standardExtensions: List<StandardExtensionEntry>,
    val allExtensions: List<ExtensionEntry>,
    val rawPem: String?,
    val rawDerHex: String,
) {
    val privateOidCount: Int
        get() = allExtensions.count { it.isPrivateEnterprise } +
            subjectAttributes.count { it.isPrivateEnterprise } +
            issuerAttributes.count { it.isPrivateEnterprise } +
            subjectAlternativeNames.count { it.isPrivateEnterprise } +
            issuerAlternativeNames.count { it.isPrivateEnterprise }
}
