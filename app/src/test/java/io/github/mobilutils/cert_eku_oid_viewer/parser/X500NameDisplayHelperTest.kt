package io.github.mobilutils.cert_eku_oid_viewer.parser

import io.github.mobilutils.cert_eku_oid_viewer.model.RdnAttribute
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class X500NameDisplayHelperTest {

    @Test
    fun extractsFirstAttributeAndHandlesNullOrMissingRdns() {
        assertNull(X500NameDisplayHelper.firstAttribute(null, BCStyle.CN))
        val name = X500Name("CN=Primary,O=Acme,OU=IT")
        assertEquals("Primary", X500NameDisplayHelper.firstAttribute(name, BCStyle.CN))
        assertEquals("Acme", X500NameDisplayHelper.firstAttribute(name, BCStyle.O))
        assertEquals("IT", X500NameDisplayHelper.firstAttribute(name, BCStyle.OU))
        assertNull(X500NameDisplayHelper.firstAttribute(name, BCStyle.C))
    }

    @Test
    fun formatDisplayNameRespectsCallerPrecedenceOptions() {
        // CN -> secondaryFallback (SAN) -> O -> fallback, excluding OU
        assertEquals(
            "san.corp.example",
            X500NameDisplayHelper.formatDisplayName(
                cn = "   ",
                org = "Acme",
                ou = "IT",
                secondaryFallback = "san.corp.example",
                fallback = "(Unnamed)",
                includeOu = false,
            ),
        )
        assertEquals(
            "(Unnamed)",
            X500NameDisplayHelper.formatDisplayName(
                cn = null,
                org = null,
                ou = "IT",
                fallback = "(Unnamed)",
                includeOu = false,
            ),
        )

        // Including OU when CN and O are absent
        assertEquals(
            "IT",
            X500NameDisplayHelper.formatDisplayName(
                cn = null,
                org = " ",
                ou = "IT",
                fallback = "(Unnamed)",
                includeOu = true,
            ),
        )

        // combineCnAndOrg joins distinct values and deduplicates matching ones (case-insensitive)
        assertEquals(
            "Issuer CA · Acme Corp",
            X500NameDisplayHelper.formatDisplayName(
                cn = "Issuer CA",
                org = "Acme Corp",
                fallback = "DN",
                combineCnAndOrg = true,
            ),
        )
        assertEquals(
            "Acme Corp",
            X500NameDisplayHelper.formatDisplayName(
                cn = "Acme Corp",
                org = "acme corp",
                fallback = "DN",
                combineCnAndOrg = true,
            ),
        )

        val attrs = listOf(
            RdnAttribute(oid = "2.5.4.10", shortName = "O", label = "Organization", value = "Acme"),
            RdnAttribute(oid = "2.5.4.3", shortName = "CN", label = "Common Name", value = "Leaf"),
        )
        assertEquals(
            "Leaf · Acme",
            X500NameDisplayHelper.formatDisplayName(attrs, fallback = "DN", combineCnAndOrg = true),
        )
    }
}
