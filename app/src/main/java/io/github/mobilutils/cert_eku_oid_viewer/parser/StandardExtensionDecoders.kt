package io.github.mobilutils.cert_eku_oid_viewer.parser

import io.github.mobilutils.cert_eku_oid_viewer.model.StandardExtensionEntry
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.x500.RDN
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.CertificatePolicies
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.GeneralSubtree
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.NameConstraints
import org.bouncycastle.asn1.x509.PolicyQualifierId
import org.bouncycastle.asn1.x509.ReasonFlags
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier
import org.bouncycastle.asn1.x509.UserNotice
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Decoders for RFC 5280 standard X.509 extensions and Microsoft ADCS / NTDS enterprise extensions.
 */
internal object StandardExtensionDecoders {

    private const val OID_MS_TEMPLATE_V1 = "1.3.6.1.4.1.311.20.2"
    private const val OID_MS_TEMPLATE_V2 = "1.3.6.1.4.1.311.21.7"
    private const val OID_MS_NTDS_CA_SECURITY = "1.3.6.1.4.1.311.25.2"
    private const val OID_MS_NTDS_OBJECT_SID = "1.3.6.1.4.1.311.25.2.1"

    fun parseStandardExtensions(extensions: Extensions?): List<StandardExtensionEntry> {
        if (extensions == null) return emptyList()
        val result = mutableListOf<StandardExtensionEntry>()

        // Key Usage (2.5.29.15)
        result.decodeStandardExtension(extensions, Extension.keyUsage, "Key Usage") { ext ->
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
        }

        // Extended Key Usage (2.5.29.37)
        result.decodeStandardExtension(extensions, Extension.extendedKeyUsage, "Extended Key Usage") { ext ->
            val eku = ExtendedKeyUsage.getInstance(ext.parsedValue)
            eku.usages.joinToString("\n") { purpose ->
                val oid = purpose.id
                val label = OidRegistry.getLabel(oid)
                if (label != oid) "$label ($oid)" else oid
            }.ifEmpty { "None" }
        }

        // Basic Constraints (2.5.29.19)
        result.decodeStandardExtension(extensions, Extension.basicConstraints, "Basic Constraints") { ext ->
            val bc = BasicConstraints.getInstance(ext.parsedValue)
            if (bc.isCA) {
                val pathLen = bc.pathLenConstraint
                if (pathLen != null) "CA: true, Max Path Length: $pathLen" else "CA: true"
            } else {
                "CA: false"
            }
        }

        // Subject Key Identifier (2.5.29.14)
        result.decodeStandardExtension(extensions, Extension.subjectKeyIdentifier, "Subject Key Identifier") { ext ->
            val ski = SubjectKeyIdentifier.getInstance(ext.parsedValue)
            Asn1Formatter.formatColonHex(ski.keyIdentifier)
        }

        // Authority Key Identifier (2.5.29.35)
        result.decodeStandardExtension(extensions, Extension.authorityKeyIdentifier, "Authority Key Identifier") { ext ->
            val aki = AuthorityKeyIdentifier.getInstance(ext.parsedValue)
            buildList {
                aki.keyIdentifier?.takeIf { it.isNotEmpty() }?.let { add("Key ID: ${Asn1Formatter.formatColonHex(it)}") }
                aki.authorityCertIssuer?.names?.takeIf { it.isNotEmpty() }?.let { names ->
                    val issuerText = names.joinToString(", ") {
                        GeneralNameDecoder.decodeGeneralName(it).let { d -> "${d.typeLabel}: ${d.value}" }
                    }
                    add("Issuer: $issuerText")
                }
                aki.authorityCertSerialNumber?.let { serial ->
                    val serialBytes = serial.toByteArray()
                        .dropWhile { it == 0.toByte() }
                        .ifEmpty { listOf(0.toByte()) }
                        .toByteArray()
                    add("Serial: ${Asn1Formatter.formatColonHex(serialBytes)}")
                }
            }.joinToString("\n").ifEmpty { "N/A" }
        }

        // Authority Information Access (1.3.6.1.5.5.7.1.1)
        result.decodeStandardExtension(extensions, Extension.authorityInfoAccess, "Authority Information Access", ::decodeAccessDescriptions)

        // Subject Information Access (1.3.6.1.5.5.7.1.11)
        result.decodeStandardExtension(extensions, Extension.subjectInfoAccess, "Subject Information Access", ::decodeAccessDescriptions)

        // CRL Distribution Points (2.5.29.31)
        result.decodeStandardExtension(extensions, Extension.cRLDistributionPoints, "CRL Distribution Points") { ext ->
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
                            GeneralNameDecoder.decodeGeneralName(it).let { d -> "${d.typeLabel}: ${d.value}" }
                        },
                    )
                    else -> parts.add(dpName.name.toString())
                }
                dp.reasons?.let { reasons ->
                    val labels = formatCrlReasonFlags(reasons)
                    if (labels.isNotEmpty()) parts.add("Reasons: $labels")
                }
                dp.crlIssuer?.names?.takeIf { it.isNotEmpty() }?.let { issuers ->
                    val issuerText = issuers.joinToString(", ") {
                        GeneralNameDecoder.decodeGeneralName(it).let { d -> "${d.typeLabel}: ${d.value}" }
                    }
                    parts.add("CRL Issuer: $issuerText")
                }
                parts.joinToString("\n").ifEmpty { null }
            }.joinToString("\n").ifEmpty { "None" }
        }

        // Certificate Policies (2.5.29.32)
        result.decodeStandardExtension(extensions, Extension.certificatePolicies, "Certificate Policies") { ext ->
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
                            qId == PolicyQualifierId.id_qt_cps && qVal != null -> "  CPS: ${Asn1Formatter.asn1LeafString(qVal)}"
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
        }

        // Name Constraints (2.5.29.30)
        result.decodeStandardExtension(extensions, Extension.nameConstraints, "Name Constraints") { ext ->
            val nc = NameConstraints.getInstance(ext.parsedValue)
            buildList {
                nc.permittedSubtrees?.takeIf { it.isNotEmpty() }?.let { list ->
                    add("Permitted:\n" + formatSubtrees(list))
                }
                nc.excludedSubtrees?.takeIf { it.isNotEmpty() }?.let { list ->
                    add("Excluded:\n" + formatSubtrees(list))
                }
            }.joinToString("\n").ifEmpty { "None" }
        }

        // Microsoft Certificate Template Name v1 (1.3.6.1.4.1.311.20.2)
        result.decodeStandardExtension(extensions, ASN1ObjectIdentifier(OID_MS_TEMPLATE_V1), "MS Certificate Template (v1)") { ext ->
            Asn1Formatter.asn1LeafString(ext.parsedValue)
        }

        // Microsoft Certificate Template Info v2 (1.3.6.1.4.1.311.21.7)
        result.decodeStandardExtension(extensions, ASN1ObjectIdentifier(OID_MS_TEMPLATE_V2), "MS Certificate Template (v2)") { ext ->
            val seq = ASN1Sequence.getInstance(ext.parsedValue)
            val templateOid = ASN1ObjectIdentifier.getInstance(seq.getObjectAt(0)).id
            val major = if (seq.size() > 1) ASN1Integer.getInstance(seq.getObjectAt(1)).value else null
            val minor = if (seq.size() > 2) ASN1Integer.getInstance(seq.getObjectAt(2)).value else null
            buildString {
                append("Template OID: $templateOid")
                if (major != null) append("\nMajor Version: $major")
                if (minor != null) append(", Minor Version: $minor")
            }
        }

        // Microsoft NTDS CA Security Extension / ObjectSID (1.3.6.1.4.1.311.25.2)
        result.decodeStandardExtension(extensions, ASN1ObjectIdentifier(OID_MS_NTDS_CA_SECURITY), "MS NTDS CA Security (AD ObjectSID)") { ext ->
            decodeMsNtdsSecurityExtension(ext.parsedValue)
        }

        return result
    }

    fun extractSkiHex(extensions: Extensions?): String? {
        val ext = extensions?.getExtension(Extension.subjectKeyIdentifier) ?: return null
        return runCatching {
            val ski = SubjectKeyIdentifier.getInstance(ext.parsedValue)
            Asn1Formatter.formatColonHex(ski.keyIdentifier)
        }.getOrNull()
    }

    fun extractAkiKeyIdHex(extensions: Extensions?): String? {
        val ext = extensions?.getExtension(Extension.authorityKeyIdentifier) ?: return null
        return runCatching {
            val aki = AuthorityKeyIdentifier.getInstance(ext.parsedValue)
            aki.keyIdentifier?.takeIf { it.isNotEmpty() }?.let { Asn1Formatter.formatColonHex(it) }
        }.getOrNull()
    }

    private fun MutableList<StandardExtensionEntry>.decodeStandardExtension(
        extensions: Extensions,
        oid: ASN1ObjectIdentifier,
        label: String,
        decoder: (Extension) -> String,
    ) {
        val ext = extensions.getExtension(oid) ?: return
        val value = runCatching { decoder(ext) }
            .getOrElse { "Parse error: ${it.message}" }
        add(StandardExtensionEntry(oid.id, ext.isCritical, label, value))
    }

    private fun decodeAccessDescriptions(ext: Extension): String {
        val accessInfo = AuthorityInformationAccess.getInstance(ext.parsedValue)
        return accessInfo.accessDescriptions.joinToString("\n") { ad ->
            val methodOid = ad.accessMethod.id
            val methodLabel = OidRegistry.getLabel(methodOid)
            val location = GeneralNameDecoder.decodeGeneralName(ad.accessLocation)
            "$methodLabel: ${location.value}"
        }.ifEmpty { "None" }
    }

    private fun decodeMsNtdsSecurityExtension(parsedValue: ASN1Encodable): String {
        val outer = ASN1Sequence.getInstance(parsedValue)
        val lines = mutableListOf<String>()
        for (i in 0 until outer.size()) {
            val innerSeq = ASN1Sequence.getInstance(Asn1Formatter.unwrapTaggedObject(outer.getObjectAt(i)))
            val oid = ASN1ObjectIdentifier.getInstance(innerSeq.getObjectAt(0)).id
            val valObj = if (innerSeq.size() > 1) Asn1Formatter.unwrapTaggedObject(innerSeq.getObjectAt(1)) else null
            val decoded = if (oid == OID_MS_NTDS_OBJECT_SID && valObj is ASN1OctetString) {
                val bytes = valObj.octets
                if (bytes.isNotEmpty() && bytes.all { it in 0x20..0x7E }) {
                    bytes.decodeToString()
                } else {
                    decodeWindowsSidBytes(bytes) ?: Asn1Formatter.formatColonHex(bytes)
                }
            } else if (valObj != null) {
                Asn1Formatter.asn1ToString(valObj, 0, 0)
            } else {
                ""
            }
            val label = OidRegistry.getLabel(oid)
            lines.add("$label: $decoded")
        }
        return lines.joinToString("\n").ifEmpty { Asn1Formatter.asn1ToString(parsedValue, 0, 0) }
    }

    fun decodeWindowsSidBytes(bytes: ByteArray): String? {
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
            val decoded = GeneralNameDecoder.decodeGeneralName(st.base)
            "  ${decoded.typeLabel}: ${decoded.value}"
        }
    }

    fun formatCrlReasonFlags(flags: ReasonFlags): String {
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
}
