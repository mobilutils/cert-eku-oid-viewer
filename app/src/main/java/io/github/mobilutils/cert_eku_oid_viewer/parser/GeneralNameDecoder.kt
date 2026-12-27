package io.github.mobilutils.cert_eku_oid_viewer.parser

import io.github.mobilutils.cert_eku_oid_viewer.model.AlternativeNameEntry
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import java.net.InetAddress

/**
 * Decodes RFC 5280 [GeneralNames] and [GeneralName] structures (SAN, IAN, AIA/SIA, CRL DP,
 * Name Constraints), including `otherName` OIDs and IPv4/IPv6 addresses with optional netmasks.
 */
internal object GeneralNameDecoder {

    fun parseAlternativeNames(
        extensions: Extensions?,
        extOid: ASN1ObjectIdentifier,
    ): List<AlternativeNameEntry> {
        val ext = extensions?.getExtension(extOid) ?: return emptyList()
        return runCatching {
            val generalNames = GeneralNames.getInstance(ext.parsedValue)
            generalNames.names.map { gn -> decodeGeneralName(gn) }
        }.getOrElse { emptyList() }
    }

    fun decodeGeneralName(gn: GeneralName): AlternativeNameEntry {
        val tag = gn.tagNo
        return when (tag) {
            GeneralName.otherName -> decodeOtherName(gn)
            GeneralName.rfc822Name -> AlternativeNameEntry(tag, "Email", Asn1Formatter.asn1LeafString(gn.name))
            GeneralName.dNSName -> AlternativeNameEntry(tag, "DNS", Asn1Formatter.asn1LeafString(gn.name))
            GeneralName.x400Address -> AlternativeNameEntry(tag, "X.400", Asn1Formatter.asn1ToString(gn.name, 0, 0))
            GeneralName.directoryName -> AlternativeNameEntry(tag, "DirName", X500Name.getInstance(gn.name).toString())
            GeneralName.ediPartyName -> AlternativeNameEntry(tag, "EDI Party", Asn1Formatter.asn1ToString(gn.name, 0, 0))
            GeneralName.uniformResourceIdentifier -> AlternativeNameEntry(tag, "URI", Asn1Formatter.asn1LeafString(gn.name))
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
            else -> AlternativeNameEntry(tag, "Tag[$tag]", Asn1Formatter.asn1ToString(gn.name, 0, 0))
        }
    }

    private fun decodeOtherName(gn: GeneralName): AlternativeNameEntry {
        return runCatching {
            val seq = ASN1Sequence.getInstance(gn.name)
            val typeId = ASN1ObjectIdentifier.getInstance(seq.getObjectAt(0)).id
            val info = OidRegistry.resolve(typeId)
            val rawVal = if (seq.size() > 1) Asn1Formatter.unwrapTaggedObject(seq.getObjectAt(1)) else null
            val valueStr = when (rawVal) {
                null -> ""
                is ASN1String -> rawVal.string
                else -> Asn1Formatter.asn1ToString(rawVal, 0, 0)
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
            AlternativeNameEntry(GeneralName.otherName, "otherName", Asn1Formatter.asn1ToString(gn.name, 0, 0))
        }
    }

    fun decodeIpAddress(name: ASN1Encodable): String {
        val octets = ASN1OctetString.getInstance(name).octets
        return when (octets.size) {
            4, 16 -> runCatching { InetAddress.getByAddress(octets).hostAddress ?: Asn1Formatter.formatColonHex(octets) }
                .getOrElse { Asn1Formatter.formatColonHex(octets) }
            8 -> {
                val ip = runCatching { InetAddress.getByAddress(octets.copyOfRange(0, 4)).hostAddress }.getOrNull()
                val mask = runCatching { InetAddress.getByAddress(octets.copyOfRange(4, 8)).hostAddress }.getOrNull()
                if (ip != null && mask != null) "$ip / $mask" else Asn1Formatter.formatColonHex(octets)
            }
            32 -> {
                val ip = runCatching { InetAddress.getByAddress(octets.copyOfRange(0, 16)).hostAddress }.getOrNull()
                val mask = runCatching { InetAddress.getByAddress(octets.copyOfRange(16, 32)).hostAddress }.getOrNull()
                if (ip != null && mask != null) "$ip / $mask" else Asn1Formatter.formatColonHex(octets)
            }
            else -> Asn1Formatter.formatColonHex(octets)
        }
    }
}
