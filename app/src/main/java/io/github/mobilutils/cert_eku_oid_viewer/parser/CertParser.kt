package io.github.mobilutils.cert_eku_oid_viewer.parser

import io.github.mobilutils.cert_eku_oid_viewer.model.CertificateSource
import io.github.mobilutils.cert_eku_oid_viewer.model.ChainRole
import io.github.mobilutils.cert_eku_oid_viewer.model.ExtensionEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.ParsedCertificate
import io.github.mobilutils.cert_eku_oid_viewer.model.RdnAttribute
import io.github.mobilutils.cert_eku_oid_viewer.model.ValidityStatus
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.util.encoders.Hex
import java.security.MessageDigest
import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.security.interfaces.DSAPublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.time.Duration
import java.time.Instant

/**
 * Pure-Kotlin X.509 certificate parser using public Bouncy Castle ASN.1 APIs (no reflection,
 * no JCA "BC" provider lookups, no Android framework dependencies).
 */
object CertParser {

    private const val EXPIRING_SOON_THRESHOLD_DAYS = 30L

    /**
     * Parse an entire X.509 certificate chain into a list of [ParsedCertificate] entries.
     */
    @Throws(CertificateParsingException::class)
    fun parseCertificateChain(
        chain: List<X509Certificate>,
        source: CertificateSource = CertificateSource.KEYCHAIN,
        alias: String? = null,
        now: Instant = Instant.now(),
    ): List<ParsedCertificate> {
        if (chain.isEmpty()) {
            throw CertificateParsingException("Certificate chain is empty")
        }

        return chain.mapIndexed { index, cert ->
            parseCertificate(
                cert = cert,
                chainIndex = index,
                chainLength = chain.size,
                source = source,
                alias = alias,
                now = now,
            )
        }
    }

    /**
     * Parse a single [X509Certificate] with optional chain position metadata.
     */
    @Throws(CertificateParsingException::class)
    fun parseCertificate(
        cert: X509Certificate,
        chainIndex: Int = 0,
        chainLength: Int = 1,
        source: CertificateSource = CertificateSource.KEYCHAIN,
        alias: String? = null,
        now: Instant = Instant.now(),
    ): ParsedCertificate {
        val encoded = try {
            cert.encoded
        } catch (e: Exception) {
            throw CertificateParsingException("Failed to encode certificate: ${e.message}", e)
        }

        val bcCert = try {
            Certificate.getInstance(encoded)
        } catch (e: Exception) {
            throw CertificateParsingException("Failed to parse X.509 ASN.1 structure: ${e.message}", e)
        }

        val extensions = bcCert.tbsCertificate.extensions

        // ── Subject & Issuer RDNs (including custom / private company OIDs) ──
        val subject = cert.subjectX500Principal.name
        val issuer = cert.issuerX500Principal.name
        val subjectAttributes = parseX500Name(bcCert.subject)
        val issuerAttributes = parseX500Name(bcCert.issuer)

        // ── Serial Number (Hex + Decimal) ─────────────────────────────
        val serialBytes = cert.serialNumber.toByteArray()
        val serialHex = serialBytes
            .dropWhile { it == 0.toByte() }
            .ifEmpty { listOf(0.toByte()) }
            .joinToString(":") { "%02X".format(it) }
        val serialDecimal = cert.serialNumber.toString(10)

        // ── Alternative Names (full GeneralNames decoding incl. otherName) ──
        val sanEntries = GeneralNameDecoder.parseAlternativeNames(extensions, Extension.subjectAlternativeName)
        val ianEntries = GeneralNameDecoder.parseAlternativeNames(extensions, Extension.issuerAlternativeName)

        // ── Primary Display Name ──────────────────────────────────────
        val primaryName = X500NameDisplayHelper.formatDisplayName(
            attributes = subjectAttributes,
            secondaryFallback = sanEntries.firstOrNull()?.value,
            fallback = subject.ifBlank { "(Unnamed Certificate)" },
            includeOu = false,
        )

        // ── Validity (accurate Instant comparison) ────────────────────
        val notBefore = cert.notBefore.toInstant()
        val notAfter = cert.notAfter.toInstant()
        val (validityStatus, daysUntilExpiry, daysUntilValid) = evaluateValidity(notBefore, notAfter, now)

        // ── Public Key (JCA + Android 9 Bouncy Castle SPKI fallback) ──
        val (pubAlgo, pubCurveOrDetail, pubKeySize) = parsePublicKeyInfo(cert, bcCert)

        // ── Signature Algorithm & Fingerprints ────────────────────────
        val sigAlgo = cert.sigAlgName ?: bcCert.signatureAlgorithm.algorithm.id
        val sha256Hex = digestHex("SHA-256", encoded)
        val sha1Hex = digestHex("SHA-1", encoded)

        // ── Self-Issued vs Verified Self-Signed ───────────────────────
        val isSelfIssued = cert.subjectX500Principal == cert.issuerX500Principal
        val isSelfSigned = isSelfIssued && runCatching { cert.verify(cert.publicKey) }.isSuccess

        // ── SKI / AKI extraction for chain linkage ────────────────────
        val skiHex = StandardExtensionDecoders.extractSkiHex(extensions)
        val akiHex = StandardExtensionDecoders.extractAkiKeyIdHex(extensions)

        // ── Chain Role ────────────────────────────────────────────────
        val isCa = extensions?.getExtension(Extension.basicConstraints)?.let { ext ->
            runCatching { BasicConstraints.getInstance(ext.parsedValue).isCA }.getOrDefault(false)
        } ?: false
        val chainRole = when {
            chainLength <= 1 -> ChainRole.SINGLE
            chainIndex == 0 -> ChainRole.LEAF
            chainIndex == chainLength - 1 && (isSelfSigned || isSelfIssued) -> ChainRole.ROOT_CA
            isCa -> ChainRole.INTERMEDIATE_CA
            else -> ChainRole.OTHER
        }

        // ── Extensions ────────────────────────────────────────────────
        val standardExtensions = StandardExtensionDecoders.parseStandardExtensions(extensions)
        val allExtensions = parseAllExtensions(extensions)

        // ── Raw Formats ───────────────────────────────────────────────
        val rawPem = runCatching { Asn1Formatter.toPem(encoded) }.getOrNull()
        val rawDerHex = Hex.toHexString(encoded).uppercase()

        return ParsedCertificate(
            version = cert.version,
            primaryName = primaryName,
            subject = subject,
            subjectAttributes = subjectAttributes,
            issuer = issuer,
            issuerAttributes = issuerAttributes,
            serialNumberHex = serialHex,
            serialNumberDecimal = serialDecimal,
            subjectAlternativeNames = sanEntries,
            issuerAlternativeNames = ianEntries,
            notBefore = notBefore,
            notAfter = notAfter,
            validityStatus = validityStatus,
            daysUntilExpiry = daysUntilExpiry,
            daysUntilValid = daysUntilValid,
            publicKeyAlgorithm = pubAlgo,
            publicKeyCurveOrDetail = pubCurveOrDetail,
            publicKeySize = pubKeySize,
            signatureAlgorithm = sigAlgo,
            sha256Fingerprint = sha256Hex,
            sha1Fingerprint = sha1Hex,
            subjectKeyIdentifier = skiHex,
            authorityKeyIdentifier = akiHex,
            isSelfIssued = isSelfIssued,
            isSelfSigned = isSelfSigned,
            chainIndex = chainIndex,
            chainLength = chainLength,
            chainRole = chainRole,
            source = source,
            alias = alias,
            standardExtensions = standardExtensions,
            allExtensions = allExtensions,
            rawPem = rawPem,
            rawDerHex = rawDerHex,
        )
    }

    /**
     * Get the human-readable label for an OID via [OidRegistry].
     */
    fun getOidLabel(oid: String): String = OidRegistry.getLabel(oid)

    /**
     * Check if a child certificate's AKI matches its parent certificate's SKI.
     * Returns null when either certificate omits AKI/SKI.
     */
    fun isChainLinkMatched(child: ParsedCertificate, parent: ParsedCertificate): Boolean? {
        val childAki = child.authorityKeyIdentifier ?: return null
        val parentSki = parent.subjectKeyIdentifier ?: return null
        return childAki.equals(parentSki, ignoreCase = true)
    }

    /**
     * Delegate to [Asn1Formatter.asn1ToString] for internal callers and tests.
     */
    internal fun asn1ToString(encodable: ASN1Encodable, indent: Int, depth: Int): String =
        Asn1Formatter.asn1ToString(encodable, indent, depth)

    // ── Validity Evaluation ───────────────────────────────────────────

    internal fun evaluateValidity(
        notBefore: Instant,
        notAfter: Instant,
        now: Instant,
    ): Triple<ValidityStatus, Long, Long> {
        if (notBefore.isAfter(notAfter)) {
            return Triple(ValidityStatus.INVALID_WINDOW, 0L, 0L)
        }

        if (now.isAfter(notAfter)) {
            val expiredHours = Duration.between(notAfter, now).toHours()
            val daysExpired = expiredHours / 24L
            return Triple(ValidityStatus.EXPIRED, -daysExpired, 0L)
        }

        val hoursUntilExpiry = Duration.between(now, notAfter).toHours()
        val daysUntilExpiry = hoursUntilExpiry / 24L

        if (now.isBefore(notBefore)) {
            val hoursUntilValid = Duration.between(now, notBefore).toHours()
            val daysUntilValid = ((hoursUntilValid + 23L) / 24L).coerceAtLeast(1L)
            return Triple(ValidityStatus.NOT_YET_VALID, daysUntilExpiry, daysUntilValid)
        }

        val status = if (daysUntilExpiry <= EXPIRING_SOON_THRESHOLD_DAYS) {
            ValidityStatus.EXPIRING_SOON
        } else {
            ValidityStatus.VALID
        }
        return Triple(status, daysUntilExpiry, 0L)
    }

    // ── X.500 Distinguished Name Parsing ──────────────────────────────

    private fun parseX500Name(name: X500Name?): List<RdnAttribute> {
        if (name == null) return emptyList()
        val attributes = mutableListOf<RdnAttribute>()
        for (rdn in name.rdNs) {
            for (atv in rdn.typesAndValues) {
                val oid = atv.type.id
                val info = OidRegistry.resolve(oid)
                val value = when (val raw = atv.value) {
                    is ASN1String -> raw.string
                    else -> Asn1Formatter.asn1ToString(raw, indent = 0, depth = 0)
                }
                attributes.add(
                    RdnAttribute(
                        oid = oid,
                        shortName = info.shortName,
                        label = info.label,
                        value = value,
                        isPrivateEnterprise = info.isPrivateEnterprise,
                        enterprisePen = info.enterprisePen,
                    )
                )
            }
        }
        return attributes
    }

    // ── Public Key Parsing (with Android 9 Bouncy Castle SPKI Fallback) ─

    private fun parsePublicKeyInfo(
        cert: X509Certificate,
        bcCert: Certificate,
    ): Triple<String, String?, Int?> {
        val spki = bcCert.subjectPublicKeyInfo
        val spkiAlgOid = spki.algorithm.algorithm.id
        val spkiAlgInfo = OidRegistry.resolveKeyOrCurve(spkiAlgOid)

        val curveFromSpki = runCatching {
            val params = spki.algorithm.parameters
            if (params is ASN1ObjectIdentifier) {
                OidRegistry.resolveKeyOrCurve(params.id) ?: (params.id to null)
            } else {
                null
            }
        }.getOrNull()

        val jcaKey = runCatching { cert.publicKey }.getOrNull()
        val algorithm = when {
            spkiAlgInfo != null -> spkiAlgInfo.first
            jcaKey != null && jcaKey.algorithm.isNotBlank() -> jcaKey.algorithm
            else -> spkiAlgOid
        }

        val bitSize: Int? = when (jcaKey) {
            is RSAPublicKey -> jcaKey.modulus.bitLength()
            is ECPublicKey -> jcaKey.params?.curve?.field?.fieldSize ?: curveFromSpki?.second
            is DSAPublicKey -> jcaKey.params?.p?.bitLength()
            else -> curveFromSpki?.second ?: spkiAlgInfo?.second
        }

        val detail = curveFromSpki?.first
        return Triple(algorithm, detail, bitSize)
    }

    // ── All Extensions (Standard + MDM + Private Company OIDs) ────────

    private fun parseAllExtensions(extensions: Extensions?): List<ExtensionEntry> {
        if (extensions == null) return emptyList()
        val result = mutableListOf<ExtensionEntry>()

        for (oid in extensions.extensionOIDs) {
            val ext = extensions.getExtension(oid) ?: continue
            val oidStr = oid.id
            val info = OidRegistry.resolve(oidStr)
            val valueBytes = ext.extnValue.octets

            val decodedValue = runCatching {
                val primitive = ASN1Primitive.fromByteArray(valueBytes)
                Asn1Formatter.asn1ToString(primitive, indent = 0, depth = 0)
            }.getOrElse {
                Asn1Formatter.tryPrintableUtf8(valueBytes)?.let { text -> "Raw UTF-8: \"$text\"" }
                    ?: "Raw binary (${valueBytes.size} bytes — not valid DER ASN.1)"
            }

            val fullHex = Hex.toHexString(valueBytes).uppercase()

            result.add(
                ExtensionEntry(
                    oid = oidStr,
                    label = info.label,
                    critical = ext.isCritical,
                    isPrivateEnterprise = info.isPrivateEnterprise,
                    enterprisePen = info.enterprisePen,
                    decodedValue = decodedValue,
                    fullHex = fullHex,
                )
            )
        }

        return result
    }

    private fun digestHex(algorithm: String, bytes: ByteArray): String {
        val digest = MessageDigest.getInstance(algorithm).digest(bytes)
        return Asn1Formatter.formatColonHex(digest)
    }
}
