package io.github.mobilutils.cert_eku_oid_viewer.parser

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
import org.bouncycastle.util.encoders.Base64
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Hardened recursive ASN.1 structure renderer and binary/PEM formatting helpers.
 */
internal object Asn1Formatter {

    private const val MAX_ASN1_DEPTH = 16

    private val ISO_UTC_FORMATTER: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC)

    /**
     * Recursively render an ASN.1 structure into human-readable text with bounded recursion,
     * inline OID resolution, string type tags, and smart OCTET STRING / IMPLICIT tag inspection.
     */
    fun asn1ToString(encodable: ASN1Encodable, indent: Int = 0, depth: Int = 0): String {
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

    fun unwrapTaggedObject(encodable: ASN1Encodable): ASN1Primitive {
        val primitive = encodable.toASN1Primitive()
        return if (primitive is ASN1TaggedObject) primitive.baseObject.toASN1Primitive() else primitive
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
                if (parsed.encoded.contentEquals(bytes) &&
                    (parsed is ASN1Sequence || parsed is ASN1Set || parsed is ASN1String || parsed is ASN1ObjectIdentifier)
                ) {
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

    fun tryPrintableUtf8(bytes: ByteArray): String? {
        if (bytes.isEmpty()) return null
        val text = runCatching { bytes.decodeToString(throwOnInvalidSequence = true) }.getOrNull() ?: return null
        if (text.isBlank()) return null
        val printable = text.all { ch ->
            ch == '\n' || ch == '\r' || ch == '\t' || (!Character.isISOControl(ch) && ch.code >= 0x20)
        }
        return if (printable) text else null
    }

    fun asn1LeafString(encodable: ASN1Encodable): String {
        val prim = encodable.toASN1Primitive()
        return when (prim) {
            is ASN1String -> prim.string
            is ASN1OctetString -> tryPrintableUtf8(prim.octets) ?: formatColonHex(prim.octets)
            else -> asn1ToString(prim, 0, 0)
        }
    }

    fun formatColonHex(bytes: ByteArray): String =
        bytes.joinToString(":") { "%02X".format(it) }

    fun toPem(encoded: ByteArray): String {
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
