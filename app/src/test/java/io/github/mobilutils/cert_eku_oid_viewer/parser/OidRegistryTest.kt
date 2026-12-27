package io.github.mobilutils.cert_eku_oid_viewer.parser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OidRegistryTest {

    @Test
    fun correctedRfc5280AndPkixOidsHaveAccurateLabels() {
        assertEquals("Domain Component (DC)", OidRegistry.getLabel("0.9.2342.19200300.100.1.25"))
        assertEquals("Biometric Info", OidRegistry.getLabel("1.3.6.1.5.5.7.1.2"))
        assertEquals("Authority Information Access (AIA)", OidRegistry.getLabel("1.3.6.1.5.5.7.1.1"))
        assertEquals("OCSP", OidRegistry.getLabel("1.3.6.1.5.5.7.48.1"))
        assertEquals("CA Issuers", OidRegistry.getLabel("1.3.6.1.5.5.7.48.2"))
        assertEquals("CRL Distribution Points", OidRegistry.getLabel("2.5.29.31"))
        assertEquals("Hold Instruction Code", OidRegistry.getLabel("2.5.29.23"))
        assertEquals("DVCS (Data Validation & Certification Server)", OidRegistry.getLabel("1.3.6.1.5.5.7.3.10"))
        assertEquals("Entrust Version Info", OidRegistry.getLabel("1.2.840.113533.7.65.0"))
    }

    @Test
    fun networkAuthAndMdmOidsAreResolved() {
        assertEquals("Any Extended Key Usage", OidRegistry.getLabel("2.5.29.37.0"))
        assertEquals("EAP over PPP (Network Auth)", OidRegistry.getLabel("1.3.6.1.5.5.7.3.13"))
        assertEquals("EAP over LAN / 802.1X (Network Auth)", OidRegistry.getLabel("1.3.6.1.5.5.7.3.14"))
        assertEquals("IPsec IKE (VPN Intermediate)", OidRegistry.getLabel("1.3.6.1.5.5.7.3.17"))
        assertEquals("MS User Principal Name (UPN)", OidRegistry.getLabel("1.3.6.1.4.1.311.20.2.3"))
        assertEquals("NAI Realm (RFC 7585 EAP)", OidRegistry.getLabel("1.3.6.1.5.5.7.8.8"))
        assertEquals("MS Certificate Template Information (v2)", OidRegistry.getLabel("1.3.6.1.4.1.311.21.7"))
        assertEquals("MS NTDS CA Security Extension", OidRegistry.getLabel("1.3.6.1.4.1.311.25.2"))
        assertEquals("Android Hardware Key Attestation", OidRegistry.getLabel("1.3.6.1.4.1.11129.2.1.17"))
    }

    @Test
    fun privateEnterpriseOidsAreClassifiedByIanaPen() {
        val unknownCompany = OidRegistry.resolve("1.3.6.1.4.1.99999.4.2")
        assertTrue(unknownCompany.isPrivateEnterprise)
        assertEquals("99999", unknownCompany.enterprisePen)
        assertNull(unknownCompany.vendorName)
        assertEquals("Private Enterprise OID (PEN #99999)", unknownCompany.label)

        val unknownMsSubOid = OidRegistry.resolve("1.3.6.1.4.1.311.99.99")
        assertTrue(unknownMsSubOid.isPrivateEnterprise)
        assertEquals("311", unknownMsSubOid.enterprisePen)
        assertEquals("Microsoft", unknownMsSubOid.vendorName)
        assertEquals("Microsoft Enterprise OID (PEN #311)", unknownMsSubOid.label)

        val standardOid = OidRegistry.resolve("2.5.29.15")
        assertFalse(standardOid.isPrivateEnterprise)
        assertNull(standardOid.enterprisePen)
    }

    @Test
    fun correctedIanaEnterprisePensMatchRegistry() {
        val markWahl = OidRegistry.resolve("1.3.6.1.4.1.1466.115.121.1.15")
        assertEquals("1466", markWahl.enterprisePen)
        assertEquals("Mark Wahl (LDAPv3)", markWahl.vendorName)
        assertEquals("Mark Wahl (LDAPv3) Enterprise OID (PEN #1466)", markWahl.label)

        val checkPoint = OidRegistry.resolve("1.3.6.1.4.1.2620.1.1")
        assertEquals("2620", checkPoint.enterprisePen)
        assertEquals("Check Point", checkPoint.vendorName)
        assertEquals("Check Point Enterprise OID (PEN #2620)", checkPoint.label)

        val openLdap = OidRegistry.resolve("1.3.6.1.4.1.4203.1.1")
        assertEquals("4203", openLdap.enterprisePen)
        assertEquals("OpenLDAP", openLdap.vendorName)
        assertEquals("OpenLDAP Enterprise OID (PEN #4203)", openLdap.label)

        val pen2322 = OidRegistry.resolve("1.3.6.1.4.1.2322.1.1")
        assertEquals("2322", pen2322.enterprisePen)
        assertNull(pen2322.vendorName)
        assertEquals("Private Enterprise OID (PEN #2322)", pen2322.label)

        val jboss = OidRegistry.resolve("1.3.6.1.4.1.18016.1.1")
        assertEquals("18016", jboss.enterprisePen)
        assertEquals("JBoss Group, LLC", jboss.vendorName)
        assertEquals("JBoss Group, LLC Enterprise OID (PEN #18016)", jboss.label)
    }

    @Test
    fun correctedAppleCertificateExtensionOidsHaveAccurateLabels() {
        assertEquals("Apple Mac Developer (Code Signing)", OidRegistry.getLabel("1.2.840.113635.100.6.1.12"))
        assertEquals("Apple Developer ID Application (Code Signing)", OidRegistry.getLabel("1.2.840.113635.100.6.1.13"))
        assertEquals("Apple Pay Leaf Certificate Marker", OidRegistry.getLabel("1.2.840.113635.100.6.29"))
    }

    @Test
    fun keyAndCurveOidsReturnAccurateNamesAndBitSizes() {
        assertEquals("RSA" to null, OidRegistry.resolveKeyOrCurve("1.2.840.113549.1.1.1"))
        assertEquals("EC" to null, OidRegistry.resolveKeyOrCurve("1.2.840.10045.2.1"))
        assertEquals("DSA" to null, OidRegistry.resolveKeyOrCurve("1.2.840.10040.4.1"))
        assertEquals("X25519" to 256, OidRegistry.resolveKeyOrCurve("1.3.101.110"))
        assertEquals("X448" to 448, OidRegistry.resolveKeyOrCurve("1.3.101.111"))
        assertEquals("Ed25519" to 256, OidRegistry.resolveKeyOrCurve("1.3.101.112"))
        assertEquals("Ed448" to 456, OidRegistry.resolveKeyOrCurve("1.3.101.113"))
        assertEquals("secp256r1 (P-256)" to 256, OidRegistry.resolveKeyOrCurve("1.2.840.10045.3.1.7"))
        assertEquals("secp384r1 (P-384)" to 384, OidRegistry.resolveKeyOrCurve("1.3.132.0.34"))
        assertEquals("secp521r1 (P-521)" to 521, OidRegistry.resolveKeyOrCurve("1.3.132.0.35"))
        assertNull(OidRegistry.resolveKeyOrCurve("1.2.3.4.5"))
    }

    @Test
    fun allKnownEnterprisePensAndCurvesResolveAccurately() {
        val expectedPens = mapOf(
            "9" to "Cisco",
            "63" to "Apple",
            "311" to "Microsoft",
            "318" to "APC",
            "2636" to "Juniper Networks",
            "6876" to "VMware / Workspace ONE",
            "8072" to "Net-SNMP",
            "11129" to "Google",
            "12356" to "Fortinet",
            "14823" to "Aruba / HPE",
            "25461" to "Palo Alto Networks",
            "32473" to "Documentation / Example (RFC 5612)",
            "44947" to "Let's Encrypt / ISRG",
        )
        for ((pen, vendor) in expectedPens) {
            val info = OidRegistry.resolve("1.3.6.1.4.1.$pen.99.1")
            assertTrue("Expected private enterprise for PEN $pen", info.isPrivateEnterprise)
            assertEquals(pen, info.enterprisePen)
            assertEquals(vendor, info.vendorName)
            assertEquals("$vendor Enterprise OID (PEN #$pen)", info.label)
        }

        assertEquals("secp256k1" to 256, OidRegistry.resolveKeyOrCurve("1.3.132.0.10"))
        assertEquals("secp192r1 (P-192)" to 192, OidRegistry.resolveKeyOrCurve("1.2.840.10045.3.1.1"))
        assertEquals("secp224r1 (P-224)" to 224, OidRegistry.resolveKeyOrCurve("1.3.132.0.33"))
        assertEquals("brainpoolP256r1" to 256, OidRegistry.resolveKeyOrCurve("1.3.36.3.3.2.8.1.1.7"))
        assertEquals("brainpoolP384r1" to 384, OidRegistry.resolveKeyOrCurve("1.3.36.3.3.2.8.1.1.11"))
        assertEquals("brainpoolP512r1" to 512, OidRegistry.resolveKeyOrCurve("1.3.36.3.3.2.8.1.1.13"))
    }

    @Test
    fun extractEnterprisePenRejectsInvalidPrefixesAndSegments() {
        assertNull(OidRegistry.extractEnterprisePen("1.2.840.113549.1.1.1"))
        assertNull(OidRegistry.extractEnterprisePen("1.3.6.1.4.1."))
        assertNull(OidRegistry.extractEnterprisePen("1.3.6.1.4.1.abc.1"))
        assertEquals("32473", OidRegistry.extractEnterprisePen("1.3.6.1.4.1.32473"))
    }
}
