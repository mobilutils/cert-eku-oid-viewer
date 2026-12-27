package io.github.mobilutils.cert_eku_oid_viewer.parser

import androidx.test.ext.junit.runners.AndroidJUnit4
import io.github.mobilutils.cert_eku_oid_viewer.model.CertificateSource
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.x509.KeyUsage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore
import java.security.cert.X509Certificate

@RunWith(AndroidJUnit4::class)
class CertParserInstrumentedTest {

    @Test
    fun asn1ToStringFormatsDerBitStringAndKeyUsageOnAndroidRuntime() {
        assertEquals(
            "BIT STRING (7 bits): 06",
            CertParser.asn1ToString(DERBitString(byteArrayOf(0x06), 1), indent = 0, depth = 0),
        )

        val keyUsage = KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign)
        assertEquals(
            "BIT STRING (7 bits): 06",
            CertParser.asn1ToString(keyUsage.toASN1Primitive(), indent = 0, depth = 0),
        )
    }

    @Test
    fun androidCaStoreKeyUsageExtensionsRenderAsBitString() {
        val keyStore = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val aliases = keyStore.aliases()
        var checkedKeyUsageCount = 0

        while (aliases.hasMoreElements()) {
            val alias = aliases.nextElement()
            val cert = keyStore.getCertificate(alias) as? X509Certificate ?: continue
            val parsed = CertParser.parseCertificate(
                cert = cert,
                source = CertificateSource.CA_SYSTEM,
                alias = alias,
            )
            val ku = parsed.allExtensions.firstOrNull { it.oid == "2.5.29.15" } ?: continue
            checkedKeyUsageCount++
            assertTrue(
                "Expected BIT STRING format for $alias, got: ${ku.decodedValue}",
                ku.decodedValue.startsWith("BIT STRING ("),
            )
            assertFalse(
                "Unexpected raw BitString hex for $alias: ${ku.decodedValue}",
                ku.decodedValue.startsWith("BitString:"),
            )
        }

        assertTrue("Expected at least one AndroidCAStore certificate with Key Usage", checkedKeyUsageCount > 0)
    }
}
