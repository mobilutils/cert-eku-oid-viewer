package io.github.mobilutils.cert_eku_oid_viewer.ui

import io.github.mobilutils.cert_eku_oid_viewer.model.AlternativeNameEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.CertificateSource
import io.github.mobilutils.cert_eku_oid_viewer.model.ChainRole
import io.github.mobilutils.cert_eku_oid_viewer.model.ExtensionEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.ParsedCertificate
import io.github.mobilutils.cert_eku_oid_viewer.model.RdnAttribute
import io.github.mobilutils.cert_eku_oid_viewer.model.StandardExtensionEntry
import io.github.mobilutils.cert_eku_oid_viewer.model.ValidityStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.ZoneId

class FormattingHelpersTest {

    @Test
    fun formatInstantDualFormatsUtcAndSpecifiedZone() {
        val instant = Instant.parse("2026-06-15T12:30:45Z")
        val formatted = formatInstantDual(instant, ZoneId.of("Europe/Paris"))
        assertTrue("Expected UTC timestamp in: $formatted", formatted.startsWith("2026-06-15 12:30:45 UTC\n("))
        assertTrue("Expected local Paris time in: $formatted", formatted.contains("2026-06-15 14:30"))
    }

    @Test
    fun penFilterMatchesPrivateEnterpriseAttributesAltNamesAndExtensions() {
        val attrs = listOf(
            RdnAttribute("2.5.4.3", "CN", "Common Name", "device.corp.example"),
            RdnAttribute("1.3.6.1.4.1.32473.1", null, "Custom PEN", "corp-id", isPrivateEnterprise = true, enterprisePen = "32473"),
        )
        val altNames = listOf(
            AlternativeNameEntry(2, "DNS", "device.corp.example"),
            AlternativeNameEntry(0, "otherName", "alice@corp.local", oid = "1.3.6.1.4.1.311.20.2.3", oidLabel = "MS UPN", isPrivateEnterprise = true, enterprisePen = "311"),
        )
        val extensions = listOf(
            ExtensionEntry("2.5.29.15", "Key Usage", critical = true, decodedValue = "BIT STRING", fullHex = "030205A0"),
            ExtensionEntry("1.3.6.1.4.1.99999.2", "Vendor Ext", critical = false, isPrivateEnterprise = true, enterprisePen = "99999", decodedValue = "UTF8String: \"prod\"", fullHex = "0C0470726F64"),
        )

        assertEquals(listOf(attrs[1]), filterRdnAttributes(attrs, PEN_FILTER_TOKEN))
        assertEquals(listOf(altNames[1]), filterAlternativeNames(altNames, PEN_FILTER_TOKEN))
        assertEquals(listOf(extensions[1]), filterAllExtensions(extensions, PEN_FILTER_TOKEN))
        assertEquals(listOf(extensions[0]), filterAllExtensions(extensions, "critical"))
        assertEquals(listOf(extensions[1]), filterAllExtensions(extensions, "0C0470726F64"))
    }

    @Test
    fun filterStandardExtensionsMatchesCriticalFlagOnlyWhenCritical() {
        val stdExts = listOf(
            StandardExtensionEntry("2.5.29.15", critical = true, label = "Key Usage", value = "Digital Signature"),
            StandardExtensionEntry("2.5.29.37", critical = false, label = "Extended Key Usage", value = "TLS Web Client Authentication"),
        )

        assertEquals(listOf(stdExts[0]), filterStandardExtensions(stdExts, "critical"))
        assertEquals(listOf(stdExts[1]), filterStandardExtensions(stdExts, "2.5.29.37"))
        assertEquals(stdExts, filterStandardExtensions(stdExts, ""))
    }

    @Test
    fun buildValidityAndCryptoRowsIncludeOptionalMetadataAndMatchQueries() {
        val cert = sampleCertificate()
        val validityRows = buildValidityRows(
            parsed = cert,
            chainLinkText = "AKI matches parent SKI",
            remainingText = "Valid (180 days remaining)",
            zoneId = ZoneId.of("UTC"),
        )
        assertTrue(validityRows.any { it.label == "Chain Position" && it.value == "1 of 2 (LEAF)" })
        assertTrue(validityRows.any { it.label == "KeyStore Alias" && it.value == "vpn-corp" && it.copyLabel == "KeyStore Alias" })
        assertTrue(validityRows.any { it.label == "Parent Chain Linkage" && it.value == "AKI matches parent SKI" })
        assertEquals(1, validityRows.count { it.matches("vpn-corp") })
        assertFalse(validityRows.first().matches("nonexistent-token"))

        val cryptoRows = buildCryptoRows(cert)
        assertTrue(cryptoRows.any { it.label == "Curve / Parameters" && it.value == "secp256r1 (P-256)" })
        assertTrue(cryptoRows.any { it.label == "Public Key Size" && it.value == "256 bits" })
        assertTrue(cryptoRows.any { it.label == "SHA-256 Fingerprint" && it.copyLabel == "SHA-256 Fingerprint" })

        assertEquals("Acme Issuing CA · Acme Corp", formatIssuerSummary(cert))
    }

    private fun sampleCertificate(): ParsedCertificate = ParsedCertificate(
        version = 3,
        primaryName = "client.corp.example",
        subject = "CN=client.corp.example,O=Acme Corp",
        subjectAttributes = listOf(
            RdnAttribute("2.5.4.3", "CN", "Common Name", "client.corp.example"),
        ),
        issuer = "CN=Acme Issuing CA,O=Acme Corp",
        issuerAttributes = listOf(
            RdnAttribute("2.5.4.3", "CN", "Common Name", "Acme Issuing CA"),
            RdnAttribute("2.5.4.10", "O", "Organization", "Acme Corp"),
        ),
        serialNumberHex = "01:AB",
        serialNumberDecimal = "427",
        subjectAlternativeNames = emptyList(),
        issuerAlternativeNames = emptyList(),
        notBefore = Instant.parse("2026-01-01T00:00:00Z"),
        notAfter = Instant.parse("2026-12-31T23:59:59Z"),
        validityStatus = ValidityStatus.VALID,
        daysUntilExpiry = 180L,
        daysUntilValid = 0L,
        publicKeyAlgorithm = "EC",
        publicKeyCurveOrDetail = "secp256r1 (P-256)",
        publicKeySize = 256,
        signatureAlgorithm = "SHA256withECDSA",
        sha256Fingerprint = "AA:BB:CC",
        sha1Fingerprint = "11:22:33",
        subjectKeyIdentifier = "01:02",
        authorityKeyIdentifier = "03:04",
        isSelfIssued = false,
        isSelfSigned = false,
        chainIndex = 0,
        chainLength = 2,
        chainRole = ChainRole.LEAF,
        source = CertificateSource.KEYCHAIN,
        alias = "vpn-corp",
        standardExtensions = emptyList(),
        allExtensions = emptyList(),
        rawPem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        rawDerHex = "3000",
    )
}
