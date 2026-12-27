package io.github.mobilutils.cert_eku_oid_viewer.parser

import io.github.mobilutils.cert_eku_oid_viewer.model.RdnAttribute
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle

/**
 * Shared helpers for extracting human-readable CN / O / OU display names from X.500 DNs
 * and parsed [RdnAttribute] lists.
 */
object X500NameDisplayHelper {

    fun firstAttribute(name: X500Name?, oid: ASN1ObjectIdentifier): String? {
        if (name == null) return null
        val rdns = name.getRDNs(oid)
        if (rdns.isEmpty()) return null
        return rdns.first().first?.value?.toString()?.takeIf { it.isNotBlank() }
    }

    fun firstRdnValue(attributes: List<RdnAttribute>, shortName: String): String? =
        attributes.firstOrNull { it.shortName == shortName }?.value?.takeIf { it.isNotBlank() }

    fun formatDisplayName(
        cn: String?,
        org: String?,
        ou: String? = null,
        secondaryFallback: String? = null,
        fallback: String,
        includeOu: Boolean = true,
        combineCnAndOrg: Boolean = false,
    ): String {
        val cleanCn = cn?.takeIf { it.isNotBlank() }
        val cleanOrg = org?.takeIf { it.isNotBlank() }
        val cleanOu = ou?.takeIf { it.isNotBlank() }
        val cleanSecondary = secondaryFallback?.takeIf { it.isNotBlank() }
        return when {
            combineCnAndOrg && cleanCn != null && cleanOrg != null &&
                !cleanCn.equals(cleanOrg, ignoreCase = true) -> "$cleanCn · $cleanOrg"
            cleanCn != null -> cleanCn
            cleanSecondary != null -> cleanSecondary
            cleanOrg != null -> cleanOrg
            includeOu && cleanOu != null -> cleanOu
            else -> fallback
        }
    }

    fun formatDisplayName(
        name: X500Name?,
        fallback: String,
        includeOu: Boolean = true,
    ): String = formatDisplayName(
        cn = firstAttribute(name, BCStyle.CN),
        org = firstAttribute(name, BCStyle.O),
        ou = if (includeOu) firstAttribute(name, BCStyle.OU) else null,
        fallback = fallback,
        includeOu = includeOu,
    )

    fun formatDisplayName(
        attributes: List<RdnAttribute>,
        fallback: String,
        secondaryFallback: String? = null,
        includeOu: Boolean = true,
        combineCnAndOrg: Boolean = false,
    ): String = formatDisplayName(
        cn = firstRdnValue(attributes, "CN"),
        org = firstRdnValue(attributes, "O"),
        ou = if (includeOu) firstRdnValue(attributes, "OU") else null,
        secondaryFallback = secondaryFallback,
        fallback = fallback,
        includeOu = includeOu,
        combineCnAndOrg = combineCnAndOrg,
    )
}
