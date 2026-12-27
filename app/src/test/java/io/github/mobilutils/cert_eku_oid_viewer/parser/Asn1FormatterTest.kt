package io.github.mobilutils.cert_eku_oid_viewer.parser

import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERGeneralizedTime
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.DERUTCTime
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x509.ReasonFlags
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger

class Asn1FormatterTest {

    @Test
    fun formatsPrimitiveAndContainerAsn1NodesAndNestedOctetStrings() {
        assertEquals("SEQUENCE {}", Asn1Formatter.asn1ToString(DERSequence()))
        assertEquals("SET {}", Asn1Formatter.asn1ToString(DERSet()))
        assertEquals("NULL", Asn1Formatter.asn1ToString(DERNull.INSTANCE))
        assertEquals("BOOLEAN true", Asn1Formatter.asn1ToString(ASN1Boolean.TRUE))
        assertEquals("ENUMERATED 3", Asn1Formatter.asn1ToString(ASN1Enumerated(3)))
        assertEquals("INTEGER 42", Asn1Formatter.asn1ToString(ASN1Integer(42)))

        val largeInt = BigInteger("123456789ABCDEF012345678", 16)
        assertEquals(
            "INTEGER 123456789ABCDEF012345678 (hex)",
            Asn1Formatter.asn1ToString(ASN1Integer(largeInt)),
        )

        assertEquals(
            "UTCTime 2026-06-15 12:00:00 UTC",
            Asn1Formatter.asn1ToString(DERUTCTime("260615120000Z")),
        )
        assertEquals(
            "GeneralizedTime 2026-06-15 12:00:00 UTC",
            Asn1Formatter.asn1ToString(DERGeneralizedTime("20260615120000Z")),
        )

        assertEquals("OCTET STRING (empty)", Asn1Formatter.asn1ToString(DEROctetString(ByteArray(0))))

        val nestedSeq = DERSequence(ASN1ObjectIdentifier("2.5.29.37.0"))
        val nestedOctet = DEROctetString(nestedSeq.encoded)
        val renderedNested = Asn1Formatter.asn1ToString(nestedOctet)
        assertTrue(renderedNested.startsWith("OCTET STRING -> SEQUENCE {"))
        assertTrue(renderedNested.contains("Any Extended Key Usage"))

        val implicitOctet = DERTaggedObject(false, 2, DEROctetString("corp.example".toByteArray()))
        assertEquals("IMPLICIT[2]: \"corp.example\" (12B)", Asn1Formatter.asn1ToString(implicitOctet))

        val explicitUtf8 = DERTaggedObject(true, 0, DERUTF8String("hello"))
        assertEquals("EXPLICIT[0]: UTF8String: \"hello\"", Asn1Formatter.asn1ToString(explicitUtf8))
    }

    @Test
    fun wrapsPemAt64CharactersPerLine() {
        val bytes = ByteArray(100) { it.toByte() }
        val pem = Asn1Formatter.toPem(bytes)
        val lines = pem.lines()
        assertEquals("-----BEGIN CERTIFICATE-----", lines.first())
        assertEquals("-----END CERTIFICATE-----", lines.last())
        assertTrue(lines.drop(1).dropLast(1).all { it.length <= 64 })
        assertEquals(64, lines[1].length)
    }

    @Test
    fun standardDecodersHandleSidBoundsAndAllCrlReasonFlags() {
        assertNull(StandardExtensionDecoders.decodeWindowsSidBytes(ByteArray(7)))
        // revision=1, subAuthCount=2, but only 8 + 4 bytes provided (needs 16)
        assertNull(StandardExtensionDecoders.decodeWindowsSidBytes(ByteArray(12).apply {
            this[0] = 1
            this[1] = 2
        }))

        val flags = ReasonFlags(ReasonFlags.superseded or ReasonFlags.cessationOfOperation)
        assertEquals(
            "superseded, cessationOfOperation",
            StandardExtensionDecoders.formatCrlReasonFlags(flags),
        )
    }
}
