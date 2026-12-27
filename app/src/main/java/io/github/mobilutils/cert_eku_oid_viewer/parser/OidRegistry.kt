package io.github.mobilutils.cert_eku_oid_viewer.parser

/**
 * Resolved metadata for an ASN.1 Object Identifier (OID).
 */
data class OidInfo(
    val oid: String,
    val label: String,
    val shortName: String? = null,
    val isPrivateEnterprise: Boolean = false,
    val enterprisePen: String? = null,
    val vendorName: String? = null,
)

/**
 * Pure-Kotlin registry of well-known public X.509, RFC 5280, network authentication (802.1X/VPN),
 * MDM / enterprise PKI (Microsoft ADCS, Google/Android, Apple, SCEP), and IANA Private Enterprise
 * Number (1.3.6.1.4.1.<PEN>.*) OIDs.
 */
object OidRegistry {

    private const val IANA_ENTERPRISE_PREFIX = "1.3.6.1.4.1."

    /**
     * Well-known IANA Private Enterprise Numbers (PENs) commonly seen in mobile/enterprise PKI.
     */
    private val KNOWN_ENTERPRISE_PENS: Map<String, String> = mapOf(
        "9" to "Cisco",
        "63" to "Apple",
        "311" to "Microsoft",
        "1466" to "Mark Wahl (LDAPv3)",
        "2620" to "Check Point",
        "2636" to "Juniper Networks",
        "318" to "APC",
        "4203" to "OpenLDAP",
        "6876" to "VMware / Workspace ONE",
        "8072" to "Net-SNMP",
        "11129" to "Google",
        "12356" to "Fortinet",
        "14823" to "Aruba / HPE",
        "18016" to "JBoss Group, LLC",
        "25461" to "Palo Alto Networks",
        "32473" to "Documentation / Example (RFC 5612)",
        "44947" to "Let's Encrypt / ISRG",
    )

    /**
     * Standard X.500 RDN short names (for structured Subject/Issuer display).
     */
    private val RDN_SHORT_NAMES: Map<String, String> = mapOf(
        "2.5.4.3" to "CN",
        "2.5.4.4" to "SN",
        "2.5.4.5" to "SERIALNUMBER",
        "2.5.4.6" to "C",
        "2.5.4.7" to "L",
        "2.5.4.8" to "ST",
        "2.5.4.9" to "STREET",
        "2.5.4.10" to "O",
        "2.5.4.11" to "OU",
        "2.5.4.12" to "TITLE",
        "2.5.4.13" to "DESCRIPTION",
        "2.5.4.15" to "BUSINESSCATEGORY",
        "2.5.4.17" to "POSTALCODE",
        "2.5.4.20" to "TELEPHONENUMBER",
        "2.5.4.41" to "NAME",
        "2.5.4.42" to "GN",
        "2.5.4.43" to "INITIALS",
        "2.5.4.44" to "GENERATIONQUALIFIER",
        "2.5.4.46" to "DNQUALIFIER",
        "2.5.4.65" to "PSEUDONYM",
        "2.5.4.97" to "ORGID",
        "0.9.2342.19200300.100.1.1" to "UID",
        "0.9.2342.19200300.100.1.25" to "DC",
        "1.2.840.113549.1.9.1" to "E",
        "1.2.840.113549.1.9.2" to "UNSTRUCTUREDNAME",
    )

    /**
     * Authoritative map of verified X.509 / PKIX / Network Auth / MDM OIDs.
     */
    private val KNOWN_OIDS: Map<String, String> = mapOf(
        // ── X.500 Subject / Issuer Attribute Types ────────────────────
        "2.5.4.3" to "Common Name",
        "2.5.4.4" to "Surname",
        "2.5.4.5" to "Serial Number",
        "2.5.4.6" to "Country",
        "2.5.4.7" to "Locality",
        "2.5.4.8" to "State or Province",
        "2.5.4.9" to "Street Address",
        "2.5.4.10" to "Organization",
        "2.5.4.11" to "Organizational Unit",
        "2.5.4.12" to "Title",
        "2.5.4.13" to "Description",
        "2.5.4.15" to "Business Category",
        "2.5.4.17" to "Postal Code",
        "2.5.4.20" to "Telephone Number",
        "2.5.4.41" to "Name",
        "2.5.4.42" to "Given Name",
        "2.5.4.43" to "Initials",
        "2.5.4.44" to "Generation Qualifier",
        "2.5.4.46" to "DN Qualifier",
        "2.5.4.65" to "Pseudonym",
        "2.5.4.97" to "Organization Identifier",
        "0.9.2342.19200300.100.1.1" to "User ID (UID)",
        "0.9.2342.19200300.100.1.25" to "Domain Component (DC)",
        "1.2.840.113549.1.9.1" to "Email Address",
        "1.2.840.113549.1.9.2" to "Unstructured Name",

        // ── RFC 5280 Standard Certificate & CRL Extensions ────────────
        "2.5.29.1" to "Authority Key Identifier (Obsolete)",
        "2.5.29.2" to "Key Attributes (Obsolete)",
        "2.5.29.3" to "Certificate Policies (Obsolete)",
        "2.5.29.9" to "Subject Directory Attributes",
        "2.5.29.14" to "Subject Key Identifier",
        "2.5.29.15" to "Key Usage",
        "2.5.29.16" to "Private Key Usage Period",
        "2.5.29.17" to "Subject Alternative Name",
        "2.5.29.18" to "Issuer Alternative Name",
        "2.5.29.19" to "Basic Constraints",
        "2.5.29.20" to "CRL Number",
        "2.5.29.21" to "CRL Reason Code",
        "2.5.29.23" to "Hold Instruction Code",
        "2.5.29.24" to "Invalidity Date",
        "2.5.29.27" to "Delta CRL Indicator",
        "2.5.29.28" to "Issuing Distribution Point",
        "2.5.29.29" to "Certificate Issuer",
        "2.5.29.30" to "Name Constraints",
        "2.5.29.31" to "CRL Distribution Points",
        "2.5.29.32" to "Certificate Policies",
        "2.5.29.32.0" to "Any Policy",
        "2.5.29.33" to "Policy Mappings",
        "2.5.29.35" to "Authority Key Identifier",
        "2.5.29.36" to "Policy Constraints",
        "2.5.29.37" to "Extended Key Usage",
        "2.5.29.37.0" to "Any Extended Key Usage",
        "2.5.29.46" to "Freshest CRL",
        "2.5.29.54" to "Inhibit Any-Policy",

        // ── PKIX Extensions, Policy Qualifiers & Access Methods ───────
        "1.3.6.1.5.5.7.1.1" to "Authority Information Access (AIA)",
        "1.3.6.1.5.5.7.1.2" to "Biometric Info",
        "1.3.6.1.5.5.7.1.3" to "Qualified Certificate Statements (QCStatements)",
        "1.3.6.1.5.5.7.1.11" to "Subject Information Access (SIA)",
        "1.3.6.1.5.5.7.1.12" to "Logotype",
        "1.3.6.1.5.5.7.1.24" to "TLS Feature (OCSP Must-Staple)",
        "1.3.6.1.5.5.7.2.1" to "CPS URI",
        "1.3.6.1.5.5.7.2.2" to "User Notice",
        "1.3.6.1.5.5.7.48.1" to "OCSP",
        "1.3.6.1.5.5.7.48.1.5" to "OCSP No Check",
        "1.3.6.1.5.5.7.48.2" to "CA Issuers",
        "1.3.6.1.5.5.7.48.3" to "Time Stamping",
        "1.3.6.1.5.5.7.48.5" to "CA Repository",

        // ── Extended Key Usages (RFC 5280, 802.1X EAP, VPN/IKEv2, PKINIT) ──
        "1.3.6.1.5.5.7.3.1" to "TLS Web Server Authentication",
        "1.3.6.1.5.5.7.3.2" to "TLS Web Client Authentication",
        "1.3.6.1.5.5.7.3.3" to "Code Signing",
        "1.3.6.1.5.5.7.3.4" to "Email Protection (S/MIME)",
        "1.3.6.1.5.5.7.3.5" to "IPsec End System",
        "1.3.6.1.5.5.7.3.6" to "IPsec Tunnel",
        "1.3.6.1.5.5.7.3.7" to "IPsec User",
        "1.3.6.1.5.5.7.3.8" to "Time Stamping",
        "1.3.6.1.5.5.7.3.9" to "OCSP Signing",
        "1.3.6.1.5.5.7.3.10" to "DVCS (Data Validation & Certification Server)",
        "1.3.6.1.5.5.7.3.11" to "SBGP Cert AA Server Auth",
        "1.3.6.1.5.5.7.3.12" to "SCVP Responder",
        "1.3.6.1.5.5.7.3.13" to "EAP over PPP (Network Auth)",
        "1.3.6.1.5.5.7.3.14" to "EAP over LAN / 802.1X (Network Auth)",
        "1.3.6.1.5.5.7.3.15" to "SCVP Server",
        "1.3.6.1.5.5.7.3.16" to "SCVP Client",
        "1.3.6.1.5.5.7.3.17" to "IPsec IKE (VPN Intermediate)",
        "1.3.6.1.5.5.7.3.20" to "SIP Domain",
        "1.3.6.1.5.5.7.3.21" to "SSH Client",
        "1.3.6.1.5.5.7.3.22" to "SSH Server",
        "1.3.6.1.5.5.7.3.27" to "CMC CA",
        "1.3.6.1.5.5.7.3.28" to "CMC RA",
        "1.3.6.1.5.2.3.4" to "Kerberos PKINIT Client Authentication",
        "1.3.6.1.5.2.3.5" to "Kerberos PKINIT KDC Authentication",

        // ── SAN otherName OIDs (RFC 5280 / Network Auth / MDM) ────────
        "1.3.6.1.5.5.7.8.4" to "Hardware Module Name",
        "1.3.6.1.5.5.7.8.5" to "XMPP Address",
        "1.3.6.1.5.5.7.8.7" to "DNS SRV Name",
        "1.3.6.1.5.5.7.8.8" to "NAI Realm (RFC 7585 EAP)",
        "1.3.6.1.5.5.7.8.9" to "SMTP UTF-8 Mailbox",
        "1.3.6.1.5.2.2" to "Kerberos Principal Name",
        "1.3.6.1.4.1.311.20.2.3" to "MS User Principal Name (UPN)",
        "1.3.6.1.4.1.311.25.1" to "MS Active Directory Object GUID",

        // ── Microsoft ADCS / Intune / Enterprise PKI OIDs ─────────────
        "1.3.6.1.4.1.311.10.3.1" to "MS Trust List Signing",
        "1.3.6.1.4.1.311.10.3.3" to "MS Server Gated Crypto",
        "1.3.6.1.4.1.311.10.3.4" to "MS Encrypted File System (EFS)",
        "1.3.6.1.4.1.311.10.3.4.1" to "MS File Recovery",
        "1.3.6.1.4.1.311.10.3.12" to "MS Document Signing",
        "1.3.6.1.4.1.311.20.2" to "MS Certificate Template Name (v1)",
        "1.3.6.1.4.1.311.20.2.1" to "MS Certificate Request Agent",
        "1.3.6.1.4.1.311.20.2.2" to "MS Smartcard Logon",
        "1.3.6.1.4.1.311.21.1" to "MS CA Version",
        "1.3.6.1.4.1.311.21.2" to "MS Previous CA Certificate Hash",
        "1.3.6.1.4.1.311.21.7" to "MS Certificate Template Information (v2)",
        "1.3.6.1.4.1.311.21.10" to "MS Application Policies",
        "1.3.6.1.4.1.311.25.2" to "MS NTDS CA Security Extension",
        "1.3.6.1.4.1.311.25.2.1" to "MS NTDS ObjectSID",

        // ── Google / Android / Certificate Transparency ───────────────
        "1.3.6.1.4.1.11129.2.1.17" to "Android Hardware Key Attestation",
        "1.3.6.1.4.1.11129.2.4.2" to "CT Precertificate SCT List",
        "1.3.6.1.4.1.11129.2.4.3" to "CT Precertificate Poison",

        // ── CA/Browser Forum Certificate Policies ─────────────────────
        "2.23.140.1.1" to "CA/B Forum Extended Validation (EV)",
        "2.23.140.1.2.1" to "CA/B Forum Domain Validated (DV)",
        "2.23.140.1.2.2" to "CA/B Forum Organization Validated (OV)",
        "2.23.140.1.2.3" to "CA/B Forum Individual Validated (IV)",

        // ── Entrust / Netscape / SCEP / Apple ─────────────────────────
        "1.2.840.113533.7.65.0" to "Entrust Version Info",
        "2.16.840.1.113730.1.1" to "Netscape Cert Type",
        "2.16.840.1.113730.1.13" to "Netscape Comment",
        "2.16.840.1.113733.1.9.2" to "SCEP Message Type",
        "2.16.840.1.113733.1.9.3" to "SCEP PKI Status",
        "2.16.840.1.113733.1.9.4" to "SCEP Fail Info",
        "2.16.840.1.113733.1.9.5" to "SCEP Sender Nonce",
        "2.16.840.1.113733.1.9.6" to "SCEP Recipient Nonce",
        "2.16.840.1.113733.1.9.7" to "SCEP Transaction ID",
        "1.2.840.113635.100.6.1.12" to "Apple Mac Developer (Code Signing)",
        "1.2.840.113635.100.6.1.13" to "Apple Developer ID Application (Code Signing)",
        "1.2.840.113635.100.6.29" to "Apple Pay Leaf Certificate Marker",
    )

    /**
     * Public key algorithm and named curve OIDs for Android 9+ fallback decoding.
     */
    private val KEY_AND_CURVE_OIDS: Map<String, Pair<String, Int?>> = mapOf(
        // Public key algorithms
        "1.2.840.113549.1.1.1" to ("RSA" to null),
        "1.2.840.10045.2.1" to ("EC" to null),
        "1.2.840.10040.4.1" to ("DSA" to null),
        "1.3.101.110" to ("X25519" to 256), // 32 bytes
        "1.3.101.111" to ("X448" to 448), // 56 bytes
        "1.3.101.112" to ("Ed25519" to 256), // 32 bytes (RFC 8032 / RFC 8410)
        "1.3.101.113" to ("Ed448" to 456), // 57 bytes encoded public key (RFC 8032 / RFC 8410)

        // Named EC curves (NIST, SECG, Brainpool)
        "1.2.840.10045.3.1.7" to ("secp256r1 (P-256)" to 256),
        "1.3.132.0.34" to ("secp384r1 (P-384)" to 384),
        "1.3.132.0.35" to ("secp521r1 (P-521)" to 521),
        "1.3.132.0.10" to ("secp256k1" to 256),
        "1.2.840.10045.3.1.1" to ("secp192r1 (P-192)" to 192),
        "1.3.132.0.33" to ("secp224r1 (P-224)" to 224),
        "1.3.36.3.3.2.8.1.1.7" to ("brainpoolP256r1" to 256),
        "1.3.36.3.3.2.8.1.1.11" to ("brainpoolP384r1" to 384),
        "1.3.36.3.3.2.8.1.1.13" to ("brainpoolP512r1" to 512),
    )

    /**
     * Extract the IANA Private Enterprise Number (PEN) from an OID under `1.3.6.1.4.1.<PEN>...`.
     */
    fun extractEnterprisePen(oid: String): String? {
        if (!oid.startsWith(IANA_ENTERPRISE_PREFIX)) return null
        val remainder = oid.removePrefix(IANA_ENTERPRISE_PREFIX)
        val pen = remainder.substringBefore('.')
        return pen.takeIf { it.isNotEmpty() && it.all(Char::isDigit) }
    }

    /**
     * Resolve rich metadata for any OID, classifying unknown `1.3.6.1.4.1.<PEN>.*`
     * entries as Private Enterprise OIDs.
     */
    fun resolve(oid: String): OidInfo {
        val knownLabel = KNOWN_OIDS[oid]
        val shortName = RDN_SHORT_NAMES[oid]
        val pen = extractEnterprisePen(oid)
        val vendorName = pen?.let { KNOWN_ENTERPRISE_PENS[it] }
        val isPrivateEnterprise = pen != null

        val label = when {
            knownLabel != null -> knownLabel
            pen != null && vendorName != null -> "$vendorName Enterprise OID (PEN #$pen)"
            pen != null -> "Private Enterprise OID (PEN #$pen)"
            else -> oid
        }

        return OidInfo(
            oid = oid,
            label = label,
            shortName = shortName,
            isPrivateEnterprise = isPrivateEnterprise,
            enterprisePen = pen,
            vendorName = vendorName,
        )
    }

    /**
     * Convenience lookup returning a human-readable label for [oid].
     */
    fun getLabel(oid: String): String = resolve(oid).label

    /**
     * Lookup public key algorithm or named EC curve name and nominal bit size by OID.
     */
    fun resolveKeyOrCurve(oid: String): Pair<String, Int?>? = KEY_AND_CURVE_OIDS[oid]
}
