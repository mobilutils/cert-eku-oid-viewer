package io.github.mobilutils.certificate_viewer_ext_attr_oids.parser

import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.AlternativeNameEntry
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.ExtensionEntry
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.ParsedCertificate
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.StandardExtensionEntry
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Object
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.util.encoders.Hex
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.cert.CertificateParsingException
import java.util.Date

/**
 * Pure-Kotlin X.509 certificate parser using Bouncy Castle for full ASN.1/OID decoding.
 *
 * This class is stateless and has no Android dependencies, making it trivial to unit-test.
 */
object CertParser {

    // ── OID → human-readable label map ──────────────────────────────────
    private val OID_LABELS: Map<String, String> by lazy {
        mapOf(
            // RFC 5280 standard extension OIDs (numeric)
            "2.5.29.1"  to "Authority Information Access",
            "2.5.29.2"  to "Key Usage",
            "2.5.29.3"  to "Extended Key Usage",
            "2.5.29.9"  to "Subject Directory Attributes",
            "2.5.29.14" to "Subject Key Identifier",
            "2.5.29.15" to "Key Usage",
            "2.5.29.16" to "Private Key Usage Period",
            "2.5.29.17" to "Subject Alternative Name",
            "2.5.29.18" to "Issuer Alternative Name",
            "2.5.29.19" to "Basic Constraints",
            "2.5.29.20" to "CRL Number",
            "2.5.29.21" to "Reason Code",
            "2.5.29.23" to "Index Refresh Time",
            "2.5.29.30" to "Name Constraints",
            "2.5.29.32" to "Certificate Policies",
            "2.5.29.33" to "Policy Mappings",
            "2.5.29.35" to "Authority Key Identifier",
            "2.5.29.36" to "Certificate Policy Constraints",
            "2.5.29.37" to "Extended Key Usage",
            "2.5.29.46" to "Freshest CRL",
            "2.5.29.54" to "Inhibit Any Policy",

            // EKU OIDs
            "1.3.6.1.5.5.7.3.1"  to "TLS Web Server Authentication",
            "1.3.6.1.5.5.7.3.2"  to "TLS Web Client Authentication",
            "1.3.6.1.5.5.7.3.3"  to "Code Signing",
            "1.3.6.1.5.5.7.3.4"  to "E-mail Protection",
            "1.3.6.1.5.5.7.3.5"  to "IPSec End System",
            "1.3.6.1.5.5.7.3.6"  to "IPSec Tunnel",
            "1.3.6.1.5.5.7.3.7"  to "IPSec User",
            "1.3.6.1.5.5.7.3.8"  to "Time Stamping",
            "1.3.6.1.5.5.7.3.9"  to "OCSP Signing",
            "1.3.6.1.5.5.7.3.10" to "IPCom Individual",

            // Microsoft OID prefixes
            "1.2.840.113533.7.65.0"  to "MS Commercial Application",
            "1.2.840.113533.7.65.1" to "MS Code Signing",
            "1.2.840.113533.7.65.2" to "MS Secure Email",
            "1.2.840.113533.7.65.4" to "MS Server Gated Crypto",
            "1.2.840.113533.7.65.5" to "MS Encrypted File System",

            // Common name OIDs
            "0.9.2342.19200300.100.1.25" to "ID_AD_CAIssuers",
            "1.3.6.1.5.5.7.1.1"  to "Authority Information Access",
            "1.3.6.1.5.5.7.1.2"  to "Authority Information Access (OCSP)",
            "1.3.6.1.4.1.311.21.21" to "MS Certificate Template",
        )
    }

    /**
     * Parse an X.509 certificate chain into an exhaustive [ParsedCertificate].
     *
     * @param chain the certificate chain (at least one cert required)
     * @throws CertificateParsingException if the certificate cannot be parsed
     */
    @Throws(CertificateParsingException::class)
    fun parseCertificateChain(chain: List<X509Certificate>): ParsedCertificate {
        if (chain.isEmpty()) {
            throw CertificateParsingException("Certificate chain is empty")
        }

        val cert = chain[0]

        // ── Basic fields ──────────────────────────────────────────────
        val subject = cert.subjectX500Principal.name
        val issuer = cert.issuerX500Principal.name
        val serial = cert.serialNumber.toString(16).uppercase()

        // ── Subject Alternative Names ─────────────────────────────────
        val sanEntries = try {
            val sanList = cert.subjectAlternativeNames ?: emptyList<List<Any>>()
            sanList.mapNotNull { entry ->
                if (entry.size == 2) {
                    val type = entry[0] as? Int ?: return@mapNotNull null
                    val value = entry[1] as? String ?: return@mapNotNull null
                    AlternativeNameEntry(type, value)
                } else null
            }
        } catch (e: Exception) {
            emptyList()
        }

        // ── Validity ──────────────────────────────────────────────────
        val notBefore = cert.notBefore
        val notAfter = cert.notAfter
        val now = Date()
        val daysUntilExpiry = kotlin.math.ceil(
            (notAfter.time - now.time).toDouble() / (1000.0 * 60 * 60 * 24)
        ).toLong()

        // ── Public key ────────────────────────────────────────────────
        val publicKey = cert.publicKey
        val pubAlgo = publicKey.algorithm
        val pubKeySize = when (publicKey) {
            is java.security.interfaces.RSAPublicKey -> publicKey.modulus.bitLength()
            is java.security.interfaces.ECPublicKey -> {
                publicKey.params?.curve?.field?.fieldSize ?: -1
            }
            is java.security.interfaces.DSAPublicKey -> {
                publicKey.params?.p?.bitLength() ?: -1
            }
            else -> -1
        }

        // ── Signature algorithm ───────────────────────────────────────
        val sigAlgo = cert.sigAlgName

        // ── SHA-256 fingerprint ───────────────────────────────────────
        val sha256 = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        val sha256Hex = sha256.joinToString(":") { "%02X".format(it) }

        // ── Self-signed check ─────────────────────────────────────────
        val isSelfSigned = cert.subjectX500Principal.equals(cert.issuerX500Principal)

        // ── Chain length ──────────────────────────────────────────────
        val chainLength = chain.size

        val bcCert = org.bouncycastle.asn1.x509.Certificate.getInstance(cert.encoded)
        val extensions = bcCert.tbsCertificate.extensions

        // ── Standard extensions ───────────────────────────────────────
        val standardExtensions = parseStandardExtensions(extensions)

        // ── All extensions (including custom OIDs) ────────────────────
        val allExtensions = parseAllExtensions(extensions)

        // ── Raw formats ───────────────────────────────────────────────
        val rawPem = try {
            cert.toPEM()
        } catch (_: Exception) {
            null
        }

        val rawDerHex = Hex.toHexString(cert.encoded).uppercase()

        return ParsedCertificate(
            subject = subject,
            issuer = issuer,
            serialNumber = serial,
            subjectAlternativeNames = sanEntries,
            notBefore = notBefore,
            notAfter = notAfter,
            daysUntilExpiry = daysUntilExpiry,
            publicKeyAlgorithm = pubAlgo,
            publicKeySize = pubKeySize,
            signatureAlgorithm = sigAlgo,
            sha256Fingerprint = sha256Hex,
            isSelfSigned = isSelfSigned,
            chainLength = chainLength,
            standardExtensions = standardExtensions,
            allExtensions = allExtensions,
            rawPem = rawPem,
            rawDerHex = rawDerHex,
        )
    }

    // ── Standard extension decoders ───────────────────────────────────────

    private fun parseStandardExtensions(extensions: Extensions?): List<StandardExtensionEntry> {
        if (extensions == null) return emptyList()

        val result = mutableListOf<StandardExtensionEntry>()

        // Key Usage
        val kuExt = extensions.getExtension(Extension.keyUsage)
        if (kuExt != null) {
            val usage = try {
                val ku = KeyUsage.getInstance(getExtensionValue(kuExt))
                val sb = StringBuilder()
                if (ku.hasUsages(KeyUsage.digitalSignature)) sb.append("DigitalSignature, ")
                if (ku.hasUsages(KeyUsage.nonRepudiation)) sb.append("ContentCommitment, ")
                if (ku.hasUsages(KeyUsage.keyEncipherment)) sb.append("KeyEncipherment, ")
                if (ku.hasUsages(KeyUsage.dataEncipherment)) sb.append("DataEncipherment, ")
                if (ku.hasUsages(KeyUsage.keyAgreement)) sb.append("KeyAgreement, ")
                if (ku.hasUsages(KeyUsage.keyCertSign)) sb.append("KeyCertSign, ")
                if (ku.hasUsages(KeyUsage.cRLSign)) sb.append("CRLSign, ")
                if (ku.hasUsages(KeyUsage.encipherOnly)) sb.append("EncipherOnly, ")
                if (ku.hasUsages(KeyUsage.decipherOnly)) sb.append("DecipherOnly, ")
                sb.removeSuffix(", ")
                sb.toString().ifEmpty { "None" }
            } catch (e: Exception) {
                "Parse error: ${e.message}"
            }
            result.add(StandardExtensionEntry(
                oid = Extension.keyUsage.toString(),
                critical = kuExt.isCritical,
                label = "Key Usage",
                value = usage
            ))
        }

        // Extended Key Usage
        val ekuExt = extensions.getExtension(Extension.extendedKeyUsage)
        if (ekuExt != null) {
            val usage = try {
                val ekus = DERSequence.getInstance(getExtensionValue(ekuExt))
                val sb = StringBuilder()
                for (i in 0 until ekus.size()) {
                    val purpose = KeyPurposeId.getInstance(ekus.getObjectAt(i))
                    sb.append(keyPurposeIdLabel(purpose)).append(", ")
                }
                sb.removeSuffix(", ")
                sb.toString().ifEmpty { "None" }
            } catch (e: Exception) {
                "Parse error: ${e.message}"
            }
            result.add(StandardExtensionEntry(
                oid = Extension.extendedKeyUsage.toString(),
                critical = ekuExt.isCritical,
                label = "Extended Key Usage",
                value = usage
            ))
        }

        // Basic Constraints
        val bcExt = extensions.getExtension(Extension.basicConstraints)
        if (bcExt != null) {
            val bc = try {
                val constraint = org.bouncycastle.asn1.x509.BasicConstraints.getInstance(getExtensionValue(bcExt))
                if (constraint.isCA) {
                    val maxPath = constraint.pathLenConstraint
                    if (maxPath != null) "CA: true, Max Path Length: $maxPath"
                    else "CA: true"
                } else {
                    "CA: false"
                }
            } catch (e: Exception) {
                "Parse error: ${e.message}"
            }
            result.add(StandardExtensionEntry(
                oid = Extension.basicConstraints.toString(),
                critical = bcExt.isCritical,
                label = "Basic Constraints",
                value = bc
            ))
        }

        // Subject Key Identifier
        val skiExt = extensions.getExtension(Extension.subjectKeyIdentifier)
        if (skiExt != null) {
            val id = try {
                val ski = org.bouncycastle.asn1.x509.SubjectKeyIdentifier.getInstance(getExtensionValue(skiExt))
                val bytes = ski.keyIdentifier
                bytes.joinToString("") { "%02X".format(it) }
            } catch (e: Exception) {
                "Parse error: ${e.message}"
            }
            result.add(StandardExtensionEntry(
                oid = Extension.subjectKeyIdentifier.toString(),
                critical = skiExt.isCritical,
                label = "Subject Key Identifier",
                value = id
            ))
        }

        // Authority Key Identifier
        val akiExt = extensions.getExtension(Extension.authorityKeyIdentifier)
        if (akiExt != null) {
            val id = try {
                val aki = org.bouncycastle.asn1.x509.AuthorityKeyIdentifier.getInstance(
                    DERSequence.getInstance(getExtensionValue(akiExt))
                )
                val keyId = aki.keyIdentifier
                if (keyId != null && keyId.isNotEmpty()) {
                    keyId.joinToString("") { "%02X".format(it) }
                } else {
                    "N/A (no key identifier)"
                }
            } catch (e: Exception) {
                "Parse error: ${e.message}"
            }
            result.add(StandardExtensionEntry(
                oid = Extension.authorityKeyIdentifier.toString(),
                critical = akiExt.isCritical,
                label = "Authority Key Identifier",
                value = id
            ))
        }

        return result
    }

    /**
     * Extract raw bytes from an Extension, unwrapping the OCTET STRING wrapper.
     * Extension.value is private, so we use getExtensionValue() helper.
     */
    private fun getExtensionValueBytes(ext: Extension): ByteArray {
        val valueField = Extension::class.java.getDeclaredField("value")
        valueField.isAccessible = true
        val valueObj = valueField.get(ext) as org.bouncycastle.asn1.ASN1OctetString
        return valueObj.octets
    }

    private fun getExtensionValue(ext: org.bouncycastle.asn1.x509.Extension): ByteArray {
        return getExtensionValueBytes(ext)
    }

    private fun keyPurposeIdLabel(purposeId: KeyPurposeId): String {
        return when (purposeId) {
            KeyPurposeId.id_kp_serverAuth -> "TLS Web Server Authentication"
            KeyPurposeId.id_kp_clientAuth -> "TLS Web Client Authentication"
            KeyPurposeId.id_kp_codeSigning -> "Code Signing"
            KeyPurposeId.id_kp_emailProtection -> "E-mail Protection"
            KeyPurposeId.id_kp_ipsecEndSystem -> "IPSec End System"
            KeyPurposeId.id_kp_ipsecTunnel -> "IPSec Tunnel"
            KeyPurposeId.id_kp_ipsecUser -> "IPSec User"
            KeyPurposeId.id_kp_timeStamping -> "Time Stamping"
            KeyPurposeId.id_kp_OCSPSigning -> "OCSP Signing"
            KeyPurposeId.id_kp_dvcs -> "DVCs"
            else -> purposeId.id
        }
    }

    // ── All extensions (including custom OIDs) ─────────────────────────

    private fun parseAllExtensions(extensions: Extensions?): List<ExtensionEntry> {
        if (extensions == null) return emptyList()

        val result = mutableListOf<ExtensionEntry>()

        // Iterate over all extension OIDs
        val oidSet = extensions.extensionOIDs
        for (oid in oidSet) {
            val ext = extensions.getExtension(oid)
            if (ext == null) continue

            val oidStr = oid.id
            val critical = ext.isCritical
            val valueBytes = getExtensionValueBytes(ext)

            // Try to unwrap OCTET STRING and parse inner ASN.1
            val decodedValue = try {
                val primitive = ASN1Primitive.fromByteArray(valueBytes) as ASN1Object
                asn1ToString(primitive, 0)
            } catch (_: Exception) {
                null
            }

            // Hex fallback (first 64 chars)
            val hexDump = Hex.toHexString(valueBytes).take(64) +
                if (valueBytes.size > 32) "..." else ""

            result.add(ExtensionEntry(
                oid = oidStr,
                critical = critical,
                decodedValue = decodedValue ?: "Could not decode ASN.1 structure",
                hexFallback = hexDump
            ))
        }

        return result
    }

    /**
     * Recursively convert an ASN.1 object to a human-readable string.
     */
    private fun asn1ToString(obj: ASN1Object, indent: Int): String {
        val prefix = "    ".repeat(indent)

        return when (obj) {
            is ASN1Sequence -> {
                val sb = StringBuilder()
                sb.append("SEQUENCE {\n")
                for (i in 0 until obj.size()) {
                    val element = obj.getObjectAt(i) as ASN1Object
                    sb.append(prefix).append("   [$i]: ${asn1ToString(element, indent + 1)}\n")
                }
                sb.append(prefix).append("}")
                sb.toString()
            }
            is ASN1Set -> {
                val sb = StringBuilder()
                sb.append("SET {\n")
                for (i in 0 until obj.size()) {
                    val element = obj.getObjectAt(i) as ASN1Object
                    sb.append(prefix).append("   [$i]: ${asn1ToString(element, indent + 1)}\n")
                }
                sb.append(prefix).append("}")
                sb.toString()
            }
            is ASN1TaggedObject -> {
                val tagStr = if (obj.isExplicit) "EXPLICIT" else "IMPLICIT"
                val tagNum = obj.tagNo
                val objContent = obj.getBaseObject() as ASN1Object
                "$tagStr[$tagNum]: ${asn1ToString(objContent, indent)}"
            }
            is ASN1String -> {
                obj.string
            }
            is ASN1Integer -> {
                obj.value.toString()
            }
            else -> {
                obj.toString()
            }
        }
    }

    /**
     * Get the human-readable label for an OID, falling back to the OID itself.
     */
    fun getOidLabel(oid: String): String {
        return OID_LABELS[oid] ?: oid
    }

    private fun X509Certificate.toPEM(): String {
        val base64 = org.bouncycastle.util.encoders.Base64.toBase64String(this.encoded)
        val sb = java.lang.StringBuilder()
        sb.append("-----BEGIN CERTIFICATE-----\n")
        var i = 0
        while (i < base64.length) {
            val end = minOf(i + 64, base64.length)
            sb.append(base64.substring(i, end)).append("\n")
            i += 64
        }
        sb.append("-----END CERTIFICATE-----")
        return sb.toString()
    }
}
