package io.github.mobilutils.cert_eku_oid_viewer.parser

import io.github.mobilutils.cert_eku_oid_viewer.model.AlternativeNameEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.CertificateSource
import io.github.mobilutils.cert_eku_oid_viewer.model.ChainRole
import io.github.mobilutils.cert_eku_oid_viewer.model.ExtensionEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.ParsedCertificate
import io.github.mobilutils.cert_eku_oid_viewer.model.RdnAttribute
import io.github.mobilutils.cert_eku_oid_viewer.model.StandardExtensionEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.ValidityStatus
import org.bouncycastle.asn1.ASN1BitString
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1GeneralizedTime
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Null
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.ASN1UTCTime
import org.bouncycastle.asn1.x500.RDN
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.CertificatePolicies
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.GeneralSubtree
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.NameConstraints
import org.bouncycastle.asn1.x509.PolicyQualifierId
import org.bouncycastle.asn1.x509.ReasonFlags
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier
import org.bouncycastle.asn1.x509.UserNotice
import org.bouncycastle.util.encoders.Base64
import org.bouncycastle.util.encoders.Hex
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.security.interfaces.DSAPublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Pure-Kotlin X.509 certificate parser using public Bouncy Castle ASN.1 APIs (no reflection,
 * no JCA "BC" provider lookups, no Android framework dependencies).
 */
object CertParser {

    private const val MAX_ASN1_DEPTH = 16
    private const val EXPIRING_SOON_THRESHOLD_DAYS = 30L
    private const val OID_MS_TEMPLATE_V1 = "1.3.6.1.4.1.311.20.2"
    private const val OID_MS_TEMPLATE_V2 = "1.3.6.1.4.1.311.21.7"
    private const val OID_MS_NTDS_CA_SECURITY = "1.3.6.1.4.1.311.25.2"
    private const val OID_MS_NTDS_OBJECT_SID = "1.3.6.1.4.1.311.25.2.1"

    private val ISO_UTC_FORMATTER: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC)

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
        val sanEntries = parseAlternativeNames(extensions, Extension.subjectAlternativeName)
        val ianEntries = parseAlternativeNames(extensions, Extension.issuerAlternativeName)

        // ── Primary Display Name ──────────────────────────────────────
        val primaryName = subjectAttributes.firstOrNull { it.shortName == "CN" }?.value
            ?.takeIf { it.isNotBlank() }
            ?: sanEntries.firstOrNull()?.value?.takeIf { it.isNotBlank() }
            ?: subjectAttributes.firstOrNull { it.shortName == "O" }?.value?.takeIf { it.isNotBlank() }
            ?: subject.ifBlank { "(Unnamed Certificate)" }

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
        val skiHex = extractSkiHex(extensions)
        val akiHex = extractAkiKeyIdHex(extensions)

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
        val standardExtensions = parseStandardExtensions(extensions)
        val allExtensions = parseAllExtensions(extensions)

        // ── Raw Formats ───────────────────────────────────────────────
        val rawPem = runCatching { toPem(encoded) }.getOrNull()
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
                    else -> asn1ToString(raw, indent = 0, depth = 0)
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

    // ── Alternative Names (GeneralNames incl. otherName & IPv4/IPv6) ──

    private fun parseAlternativeNames(
        extensions: Extensions?,
        extOid: ASN1ObjectIdentifier,
    ): List<AlternativeNameEntry> {
        val ext = extensions?.getExtension(extOid) ?: return emptyList()
        return runCatching {
            val generalNames = GeneralNames.getInstance(ext.parsedValue)
            generalNames.names.map { gn -> decodeGeneralName(gn) }
        }.getOrElse { emptyList() }
    }

    private fun decodeGeneralName(gn: GeneralName): AlternativeNameEntry {
        val tag = gn.tagNo
        return when (tag) {
            GeneralName.otherName -> decodeOtherName(gn)
            GeneralName.rfc822Name -> AlternativeNameEntry(tag, "Email", asn1LeafString(gn.name))
            GeneralName.dNSName -> AlternativeNameEntry(tag, "DNS", asn1LeafString(gn.name))
            GeneralName.x400Address -> AlternativeNameEntry(tag, "X.400", asn1ToString(gn.name, 0, 0))
            GeneralName.directoryName -> AlternativeNameEntry(tag, "DirName", X500Name.getInstance(gn.name).toString())
            GeneralName.ediPartyName -> AlternativeNameEntry(tag, "EDI Party", asn1ToString(gn.name, 0, 0))
            GeneralName.uniformResourceIdentifier -> AlternativeNameEntry(tag, "URI", asn1LeafString(gn.name))
            GeneralName.iPAddress -> AlternativeNameEntry(tag, "IP", decodeIpAddress(gn.name))
            GeneralName.registeredID -> {
                val oid = ASN1ObjectIdentifier.getInstance(gn.name).id
                val info = OidRegistry.resolve(oid)
                val display = if (info.label != oid) "$oid (${info.label})" else oid
                AlternativeNameEntry(
                    tagNo = tag,
                    typeLabel = "RID",
                    value = display,
                    oid = oid,
                    oidLabel = info.label,
                    isPrivateEnterprise = info.isPrivateEnterprise,
                    enterprisePen = info.enterprisePen,
                )
            }
            else -> AlternativeNameEntry(tag, "Tag[$tag]", asn1ToString(gn.name, 0, 0))
        }
    }

    private fun decodeOtherName(gn: GeneralName): AlternativeNameEntry {
        return runCatching {
            val seq = ASN1Sequence.getInstance(gn.name)
            val typeId = ASN1ObjectIdentifier.getInstance(seq.getObjectAt(0)).id
            val info = OidRegistry.resolve(typeId)
            val rawVal = if (seq.size() > 1) {
                val second = seq.getObjectAt(1).toASN1Primitive()
                if (second is ASN1TaggedObject) second.baseObject else second
            } else {
                null
            }
            val valueStr = when (rawVal) {
                null -> ""
                is ASN1String -> rawVal.string
                else -> asn1ToString(rawVal, 0, 0)
            }
            val typeLabel = if (info.label != typeId) "otherName (${info.label})" else "otherName"
            AlternativeNameEntry(
                tagNo = GeneralName.otherName,
                typeLabel = typeLabel,
                value = valueStr,
                oid = typeId,
                oidLabel = info.label,
                isPrivateEnterprise = info.isPrivateEnterprise,
                enterprisePen = info.enterprisePen,
            )
        }.getOrElse {
            AlternativeNameEntry(GeneralName.otherName, "otherName", asn1ToString(gn.name, 0, 0))
        }
    }

    private fun decodeIpAddress(name: ASN1Encodable): String {
        val octets = ASN1OctetString.getInstance(name).octets
        return when (octets.size) {
            4, 16 -> runCatching { InetAddress.getByAddress(octets).hostAddress ?: formatColonHex(octets) }
                .getOrElse { formatColonHex(octets) }
            8 -> {
                val ip = runCatching { InetAddress.getByAddress(octets.copyOfRange(0, 4)).hostAddress }.getOrNull()
                val mask = runCatching { InetAddress.getByAddress(octets.copyOfRange(4, 8)).hostAddress }.getOrNull()
                if (ip != null && mask != null) "$ip / $mask" else formatColonHex(octets)
            }
            32 -> {
                val ip = runCatching { InetAddress.getByAddress(octets.copyOfRange(0, 16)).hostAddress }.getOrNull()
                val mask = runCatching { InetAddress.getByAddress(octets.copyOfRange(16, 32)).hostAddress }.getOrNull()
                if (ip != null && mask != null) "$ip / $mask" else formatColonHex(octets)
            }
            else -> formatColonHex(octets)
        }
    }

    // ── Standard & Enterprise Extension Decoders ──────────────────────

    private fun parseStandardExtensions(extensions: Extensions?): List<StandardExtensionEntry> {
        if (extensions == null) return emptyList()
        val result = mutableListOf<StandardExtensionEntry>()

        // Key Usage (2.5.29.15)
        extensions.getExtension(Extension.keyUsage)?.let { ext ->
            val value = runCatching {
                val ku = KeyUsage.getInstance(ext.parsedValue)
                buildList {
                    if (ku.hasUsages(KeyUsage.digitalSignature)) add("Digital Signature")
                    if (ku.hasUsages(KeyUsage.nonRepudiation)) add("Content Commitment (Non-Repudiation)")
                    if (ku.hasUsages(KeyUsage.keyEncipherment)) add("Key Encipherment")
                    if (ku.hasUsages(KeyUsage.dataEncipherment)) add("Data Encipherment")
                    if (ku.hasUsages(KeyUsage.keyAgreement)) add("Key Agreement")
                    if (ku.hasUsages(KeyUsage.keyCertSign)) add("Certificate Sign")
                    if (ku.hasUsages(KeyUsage.cRLSign)) add("CRL Sign")
                    if (ku.hasUsages(KeyUsage.encipherOnly)) add("Encipher Only")
                    if (ku.hasUsages(KeyUsage.decipherOnly)) add("Decipher Only")
                }.joinToString(", ").ifEmpty { "None" }
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(Extension.keyUsage.id, ext.isCritical, "Key Usage", value))
        }

        // Extended Key Usage (2.5.29.37)
        extensions.getExtension(Extension.extendedKeyUsage)?.let { ext ->
            val value = runCatching {
                val eku = ExtendedKeyUsage.getInstance(ext.parsedValue)
                eku.usages.joinToString("\n") { purpose ->
                    val oid = purpose.id
                    val label = OidRegistry.getLabel(oid)
                    if (label != oid) "$label ($oid)" else oid
                }.ifEmpty { "None" }
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(Extension.extendedKeyUsage.id, ext.isCritical, "Extended Key Usage", value))
        }

        // Basic Constraints (2.5.29.19)
        extensions.getExtension(Extension.basicConstraints)?.let { ext ->
            val value = runCatching {
                val bc = BasicConstraints.getInstance(ext.parsedValue)
                if (bc.isCA) {
                    val pathLen = bc.pathLenConstraint
                    if (pathLen != null) "CA: true, Max Path Length: $pathLen" else "CA: true"
                } else {
                    "CA: false"
                }
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(Extension.basicConstraints.id, ext.isCritical, "Basic Constraints", value))
        }

        // Subject Key Identifier (2.5.29.14)
        extensions.getExtension(Extension.subjectKeyIdentifier)?.let { ext ->
            val value = runCatching {
                val ski = SubjectKeyIdentifier.getInstance(ext.parsedValue)
                formatColonHex(ski.keyIdentifier)
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(Extension.subjectKeyIdentifier.id, ext.isCritical, "Subject Key Identifier", value))
        }

        // Authority Key Identifier (2.5.29.35)
        extensions.getExtension(Extension.authorityKeyIdentifier)?.let { ext ->
            val value = runCatching {
                val aki = AuthorityKeyIdentifier.getInstance(ext.parsedValue)
                buildList {
                    aki.keyIdentifier?.takeIf { it.isNotEmpty() }?.let { add("Key ID: ${formatColonHex(it)}") }
                    aki.authorityCertIssuer?.names?.takeIf { it.isNotEmpty() }?.let { names ->
                        val issuerText = names.joinToString(", ") { decodeGeneralName(it).let { d -> "${d.typeLabel}: ${d.value}" } }
                        add("Issuer: $issuerText")
                    }
                    aki.authorityCertSerialNumber?.let { serial ->
                        val serialBytes = serial.toByteArray()
                            .dropWhile { it == 0.toByte() }
                            .ifEmpty { listOf(0.toByte()) }
                            .toByteArray()
                        add("Serial: ${formatColonHex(serialBytes)}")
                    }
                }.joinToString("\n").ifEmpty { "N/A" }
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(Extension.authorityKeyIdentifier.id, ext.isCritical, "Authority Key Identifier", value))
        }

        // Authority Information Access (1.3.6.1.5.5.7.1.1)
        extensions.getExtension(Extension.authorityInfoAccess)?.let { ext ->
            val value = runCatching {
                val aia = AuthorityInformationAccess.getInstance(ext.parsedValue)
                aia.accessDescriptions.joinToString("\n") { ad ->
                    val methodOid = ad.accessMethod.id
                    val methodLabel = OidRegistry.getLabel(methodOid)
                    val location = decodeGeneralName(ad.accessLocation)
                    "$methodLabel: ${location.value}"
                }.ifEmpty { "None" }
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(Extension.authorityInfoAccess.id, ext.isCritical, "Authority Information Access", value))
        }

        // Subject Information Access (1.3.6.1.5.5.7.1.11)
        extensions.getExtension(Extension.subjectInfoAccess)?.let { ext ->
            val value = runCatching {
                val sia = AuthorityInformationAccess.getInstance(ext.parsedValue)
                sia.accessDescriptions.joinToString("\n") { ad ->
                    val methodOid = ad.accessMethod.id
                    val methodLabel = OidRegistry.getLabel(methodOid)
                    val location = decodeGeneralName(ad.accessLocation)
                    "$methodLabel: ${location.value}"
                }.ifEmpty { "None" }
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(Extension.subjectInfoAccess.id, ext.isCritical, "Subject Information Access", value))
        }

        // CRL Distribution Points (2.5.29.31)
        extensions.getExtension(Extension.cRLDistributionPoints)?.let { ext ->
            val value = runCatching {
                val crlDist = CRLDistPoint.getInstance(ext.parsedValue)
                crlDist.distributionPoints.mapNotNull { dp ->
                    val parts = mutableListOf<String>()
                    val dpName = dp.distributionPoint
                    when {
                        dpName == null -> Unit
                        dpName.type == DistributionPointName.NAME_RELATIVE_TO_CRL_ISSUER -> {
                            val rdn = runCatching { RDN.getInstance(dpName.name) }.getOrNull()
                            if (rdn != null) {
                                parts.add("Relative Name: ${X500Name(arrayOf(rdn))}")
                            } else {
                                parts.add("Relative Name: ${dpName.name}")
                            }
                        }
                        dpName.name is GeneralNames -> parts.add(
                            (dpName.name as GeneralNames).names.joinToString("\n") {
                                decodeGeneralName(it).let { d -> "${d.typeLabel}: ${d.value}" }
                            },
                        )
                        else -> parts.add(dpName.name.toString())
                    }
                    dp.reasons?.let { reasons ->
                        val labels = formatCrlReasonFlags(reasons)
                        if (labels.isNotEmpty()) parts.add("Reasons: $labels")
                    }
                    dp.crlIssuer?.names?.takeIf { it.isNotEmpty() }?.let { issuers ->
                        val issuerText = issuers.joinToString(", ") { decodeGeneralName(it).let { d -> "${d.typeLabel}: ${d.value}" } }
                        parts.add("CRL Issuer: $issuerText")
                    }
                    parts.joinToString("\n").ifEmpty { null }
                }.joinToString("\n").ifEmpty { "None" }
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(Extension.cRLDistributionPoints.id, ext.isCritical, "CRL Distribution Points", value))
        }

        // Certificate Policies (2.5.29.32)
        extensions.getExtension(Extension.certificatePolicies)?.let { ext ->
            val value = runCatching {
                val policies = CertificatePolicies.getInstance(ext.parsedValue)
                policies.policyInformation.joinToString("\n") { pi ->
                    val oid = pi.policyIdentifier.id
                    val label = OidRegistry.getLabel(oid)
                    val header = if (label != oid) "$label ($oid)" else oid
                    val qualifiers = pi.policyQualifiers
                    if (qualifiers == null || qualifiers.size() == 0) {
                        header
                    } else {
                        val qualLines = (0 until qualifiers.size()).mapNotNull { i ->
                            val qSeq = ASN1Sequence.getInstance(qualifiers.getObjectAt(i))
                            val qId = ASN1ObjectIdentifier.getInstance(qSeq.getObjectAt(0))
                            val qVal = if (qSeq.size() > 1) qSeq.getObjectAt(1) else null
                            when {
                                qId == PolicyQualifierId.id_qt_cps && qVal != null -> "  CPS: ${asn1LeafString(qVal)}"
                                qId == PolicyQualifierId.id_qt_unotice && qVal != null -> {
                                    val userNotice = runCatching { UserNotice.getInstance(qVal) }.getOrNull()
                                    if (userNotice != null) {
                                        val refText = userNotice.noticeRef?.let { ref ->
                                            val org = ref.organization?.string.orEmpty()
                                            val nums = ref.noticeNumbers?.joinToString(", ") { it.value.toString() }.orEmpty()
                                            when {
                                                org.isNotEmpty() && nums.isNotEmpty() -> "$org #$nums"
                                                org.isNotEmpty() -> org
                                                nums.isNotEmpty() -> "#$nums"
                                                else -> null
                                            }
                                        }
                                        val explicitText = userNotice.explicitText?.string
                                        val combined = listOfNotNull(
                                            refText?.let { "Ref: $it" },
                                            explicitText,
                                        ).joinToString(" — ")
                                        combined.ifEmpty { null }?.let { "  Notice: $it" }
                                    } else {
                                        null
                                    }
                                }
                                else -> null
                            }
                        }
                        if (qualLines.isEmpty()) header else "$header\n${qualLines.joinToString("\n")}"
                    }
                }.ifEmpty { "None" }
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(Extension.certificatePolicies.id, ext.isCritical, "Certificate Policies", value))
        }

        // Name Constraints (2.5.29.30)
        extensions.getExtension(Extension.nameConstraints)?.let { ext ->
            val value = runCatching {
                val nc = NameConstraints.getInstance(ext.parsedValue)
                buildList {
                    nc.permittedSubtrees?.takeIf { it.isNotEmpty() }?.let { list ->
                        add("Permitted:\n" + formatSubtrees(list))
                    }
                    nc.excludedSubtrees?.takeIf { it.isNotEmpty() }?.let { list ->
                        add("Excluded:\n" + formatSubtrees(list))
                    }
                }.joinToString("\n").ifEmpty { "None" }
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(Extension.nameConstraints.id, ext.isCritical, "Name Constraints", value))
        }

        // Microsoft Certificate Template Name v1 (1.3.6.1.4.1.311.20.2)
        extensions.getExtension(ASN1ObjectIdentifier(OID_MS_TEMPLATE_V1))?.let { ext ->
            val value = runCatching {
                asn1LeafString(ext.parsedValue)
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(OID_MS_TEMPLATE_V1, ext.isCritical, "MS Certificate Template (v1)", value))
        }

        // Microsoft Certificate Template Info v2 (1.3.6.1.4.1.311.21.7)
        extensions.getExtension(ASN1ObjectIdentifier(OID_MS_TEMPLATE_V2))?.let { ext ->
            val value = runCatching {
                val seq = ASN1Sequence.getInstance(ext.parsedValue)
                val templateOid = ASN1ObjectIdentifier.getInstance(seq.getObjectAt(0)).id
                val major = if (seq.size() > 1) ASN1Integer.getInstance(seq.getObjectAt(1)).value else null
                val minor = if (seq.size() > 2) ASN1Integer.getInstance(seq.getObjectAt(2)).value else null
                buildString {
                    append("Template OID: $templateOid")
                    if (major != null) append("\nMajor Version: $major")
                    if (minor != null) append(", Minor Version: $minor")
                }
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(OID_MS_TEMPLATE_V2, ext.isCritical, "MS Certificate Template (v2)", value))
        }

        // Microsoft NTDS CA Security Extension / ObjectSID (1.3.6.1.4.1.311.25.2)
        extensions.getExtension(ASN1ObjectIdentifier(OID_MS_NTDS_CA_SECURITY))?.let { ext ->
            val value = runCatching {
                decodeMsNtdsSecurityExtension(ext.parsedValue)
            }.getOrElse { "Parse error: ${it.message}" }

            result.add(StandardExtensionEntry(OID_MS_NTDS_CA_SECURITY, ext.isCritical, "MS NTDS CA Security (AD ObjectSID)", value))
        }

        return result
    }

    private fun decodeMsNtdsSecurityExtension(parsedValue: ASN1Encodable): String {
        val outer = ASN1Sequence.getInstance(parsedValue)
        val lines = mutableListOf<String>()
        for (i in 0 until outer.size()) {
            val tagged = outer.getObjectAt(i).toASN1Primitive()
            val innerSeq = if (tagged is ASN1TaggedObject) {
                ASN1Sequence.getInstance(tagged.baseObject)
            } else {
                ASN1Sequence.getInstance(tagged)
            }
            val oid = ASN1ObjectIdentifier.getInstance(innerSeq.getObjectAt(0)).id
            val valObj = if (innerSeq.size() > 1) {
                val second = innerSeq.getObjectAt(1).toASN1Primitive()
                if (second is ASN1TaggedObject) second.baseObject else second
            } else {
                null
            }
            val decoded = if (oid == OID_MS_NTDS_OBJECT_SID && valObj is ASN1OctetString) {
                val bytes = valObj.octets
                if (bytes.isNotEmpty() && bytes.all { it in 0x20..0x7E }) {
                    bytes.decodeToString()
                } else {
                    decodeWindowsSidBytes(bytes) ?: formatColonHex(bytes)
                }
            } else if (valObj != null) {
                asn1ToString(valObj, 0, 0)
            } else {
                ""
            }
            val label = OidRegistry.getLabel(oid)
            lines.add("$label: $decoded")
        }
        return lines.joinToString("\n").ifEmpty { asn1ToString(parsedValue, 0, 0) }
    }

    private fun decodeWindowsSidBytes(bytes: ByteArray): String? {
        if (bytes.size < 8) return null
        val revision = bytes[0].toInt() and 0xFF
        val subAuthCount = bytes[1].toInt() and 0xFF
        if (bytes.size < 8 + subAuthCount * 4) return null
        var authority = 0L
        for (i in 2..7) {
            authority = (authority shl 8) or (bytes[i].toLong() and 0xFFL)
        }
        val sb = StringBuilder("S-$revision-$authority")
        val buf = ByteBuffer.wrap(bytes, 8, subAuthCount * 4).order(ByteOrder.LITTLE_ENDIAN)
        repeat(subAuthCount) {
            val subAuth = buf.int.toLong() and 0xFFFFFFFFL
            sb.append('-').append(subAuth)
        }
        return sb.toString()
    }

    private fun formatSubtrees(subtrees: Array<GeneralSubtree>): String {
        return subtrees.joinToString("\n") { st ->
            val decoded = decodeGeneralName(st.base)
            "  ${decoded.typeLabel}: ${decoded.value}"
        }
    }

    private fun extractSkiHex(extensions: Extensions?): String? {
        val ext = extensions?.getExtension(Extension.subjectKeyIdentifier) ?: return null
        return runCatching {
            val ski = SubjectKeyIdentifier.getInstance(ext.parsedValue)
            formatColonHex(ski.keyIdentifier)
        }.getOrNull()
    }

    private fun extractAkiKeyIdHex(extensions: Extensions?): String? {
        val ext = extensions?.getExtension(Extension.authorityKeyIdentifier) ?: return null
        return runCatching {
            val aki = AuthorityKeyIdentifier.getInstance(ext.parsedValue)
            aki.keyIdentifier?.takeIf { it.isNotEmpty() }?.let { formatColonHex(it) }
        }.getOrNull()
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
                asn1ToString(primitive, indent = 0, depth = 0)
            }.getOrElse {
                tryPrintableUtf8(valueBytes)?.let { text -> "Raw UTF-8: \"$text\"" }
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

    // ── Hardened Recursive ASN.1 Formatter ────────────────────────────

    /**
     * Recursively render an ASN.1 structure into human-readable text with bounded recursion,
     * inline OID resolution, string type tags, and smart OCTET STRING / IMPLICIT tag inspection.
     */
    internal fun asn1ToString(encodable: ASN1Encodable, indent: Int, depth: Int): String {
        if (depth >= MAX_ASN1_DEPTH) {
            return "... (max ASN.1 depth $MAX_ASN1_DEPTH reached)"
        }
        val prefix = "  ".repeat(indent)
        val obj = encodable.toASN1Primitive()

        return when (obj) {
            is ASN1Sequence -> {
                if (obj.size() == 0) return "SEQUENCE {}"
                val sb = StringBuilder("SEQUENCE {\n")
                for (i in 0 until obj.size()) {
                    val element = obj.getObjectAt(i)
                    sb.append(prefix)
                        .append("  [$i]: ")
                        .append(asn1ToString(element, indent + 1, depth + 1))
                        .append('\n')
                }
                sb.append(prefix).append('}')
                sb.toString()
            }
            is ASN1Set -> {
                if (obj.size() == 0) return "SET {}"
                val sb = StringBuilder("SET {\n")
                for (i in 0 until obj.size()) {
                    val element = obj.getObjectAt(i)
                    sb.append(prefix)
                        .append("  [$i]: ")
                        .append(asn1ToString(element, indent + 1, depth + 1))
                        .append('\n')
                }
                sb.append(prefix).append('}')
                sb.toString()
            }
            is ASN1TaggedObject -> {
                val tagMode = if (obj.isExplicit) "EXPLICIT" else "IMPLICIT"
                val base = obj.baseObject
                val rendered = if (!obj.isExplicit && base is ASN1OctetString) {
                    formatOctetString(base.octets, indent, depth + 1)
                } else {
                    asn1ToString(base, indent, depth + 1)
                }
                "$tagMode[${obj.tagNo}]: $rendered"
            }
            is ASN1ObjectIdentifier -> {
                val oid = obj.id
                val label = OidRegistry.getLabel(oid)
                if (label != oid) "OID $oid ($label)" else "OID $oid"
            }
            is ASN1BitString -> {
                val bytes = obj.bytes
                "BIT STRING (${bytes.size * 8 - obj.padBits} bits): ${formatColonHex(bytes)}"
            }
            is ASN1String -> {
                val typeName = obj.javaClass.simpleName.removePrefix("DER").removePrefix("DL")
                "$typeName: \"${obj.string}\""
            }
            is ASN1Integer -> {
                val big = obj.value
                if (big.bitLength() > 64) {
                    "INTEGER ${big.toString(16).uppercase()} (hex)"
                } else {
                    "INTEGER $big"
                }
            }
            is ASN1Enumerated -> "ENUMERATED ${obj.value}"
            is ASN1Boolean -> "BOOLEAN ${obj.isTrue}"
            is ASN1UTCTime -> runCatching {
                "UTCTime ${ISO_UTC_FORMATTER.format(obj.date.toInstant())}"
            }.getOrElse { "UTCTime ${obj.time}" }
            is ASN1GeneralizedTime -> runCatching {
                "GeneralizedTime ${ISO_UTC_FORMATTER.format(obj.date.toInstant())}"
            }.getOrElse { "GeneralizedTime ${obj.time}" }
            is ASN1OctetString -> formatOctetString(obj.octets, indent, depth + 1)
            is ASN1Null -> "NULL"
            else -> obj.toString()
        }
    }

    private fun formatOctetString(bytes: ByteArray, indent: Int, nextDepth: Int): String {
        if (bytes.isEmpty()) return "OCTET STRING (empty)"

        // 1. Check if the bytes are clean printable ASCII / UTF-8 text (e.g. URLs, private string attributes)
        tryPrintableUtf8(bytes)?.let { text ->
            return "\"$text\" (${bytes.size}B)"
        }

        // 2. Check if the OCTET STRING encapsulates a nested DER ASN.1 structure (common in private extensions)
        if (nextDepth < MAX_ASN1_DEPTH && bytes.size >= 2) {
            val nested = runCatching {
                val parsed = ASN1Primitive.fromByteArray(bytes)
                if (parsed.encoded.contentEquals(bytes) && (parsed is ASN1Sequence || parsed is ASN1Set || parsed is ASN1String || parsed is ASN1ObjectIdentifier)) {
                    asn1ToString(parsed, indent, nextDepth)
                } else {
                    null
                }
            }.getOrNull()
            if (nested != null) {
                return "OCTET STRING -> $nested"
            }
        }

        // 3. Fallback to colon-separated hex
        return "OCTET STRING (${bytes.size}B): ${formatColonHex(bytes)}"
    }

    private fun tryPrintableUtf8(bytes: ByteArray): String? {
        if (bytes.isEmpty()) return null
        val text = runCatching { bytes.decodeToString(throwOnInvalidSequence = true) }.getOrNull() ?: return null
        if (text.isBlank()) return null
        val printable = text.all { ch ->
            ch == '\n' || ch == '\r' || ch == '\t' || (!Character.isISOControl(ch) && ch.code >= 0x20)
        }
        return if (printable) text else null
    }

    private fun asn1LeafString(encodable: ASN1Encodable): String {
        val prim = encodable.toASN1Primitive()
        return when (prim) {
            is ASN1String -> prim.string
            is ASN1OctetString -> tryPrintableUtf8(prim.octets) ?: formatColonHex(prim.octets)
            else -> asn1ToString(prim, 0, 0)
        }
    }

    private fun digestHex(algorithm: String, bytes: ByteArray): String {
        val digest = MessageDigest.getInstance(algorithm).digest(bytes)
        return formatColonHex(digest)
    }

    private fun formatCrlReasonFlags(flags: ReasonFlags): String {
        val bits = flags.intValue()
        val mapping = listOf(
            ReasonFlags.unused to "unused",
            ReasonFlags.keyCompromise to "keyCompromise",
            ReasonFlags.cACompromise to "cACompromise",
            ReasonFlags.affiliationChanged to "affiliationChanged",
            ReasonFlags.superseded to "superseded",
            ReasonFlags.cessationOfOperation to "cessationOfOperation",
            ReasonFlags.certificateHold to "certificateHold",
            ReasonFlags.privilegeWithdrawn to "privilegeWithdrawn",
            ReasonFlags.aACompromise to "aACompromise",
        )
        return mapping.filter { (mask, _) -> (bits and mask) != 0 }.joinToString(", ") { it.second }
    }

    private fun formatColonHex(bytes: ByteArray): String =
        bytes.joinToString(":") { "%02X".format(it) }

    private fun toPem(encoded: ByteArray): String {
        val base64 = Base64.toBase64String(encoded)
        val sb = StringBuilder("-----BEGIN CERTIFICATE-----\n")
        var i = 0
        while (i < base64.length) {
            val end = minOf(i + 64, base64.length)
            sb.append(base64, i, end).append('\n')
            i += 64
        }
        sb.append("-----END CERTIFICATE-----")
        return sb.toString()
    }
}
