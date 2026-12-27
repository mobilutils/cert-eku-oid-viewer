package io.github.mobilutils.cert_eku_oid_viewer.parser

import io.github.mobilutils.cert_eku_oid_viewer.model.CertificateSource
import io.github.mobilutils.cert_eku_oid_viewer.model.ChainRole
import io.github.mobilutils.cert_eku_oid_viewer.model.ValidityStatus
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERIA5String
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.AccessDescription
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.CertificatePolicies
import org.bouncycastle.asn1.x509.DistributionPoint
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.ExtensionsGenerator
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.PolicyInformation
import org.bouncycastle.asn1.x509.PolicyQualifierId
import org.bouncycastle.asn1.x509.PolicyQualifierInfo
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Date

class CertParserTest {

    private val now = Instant.parse("2026-06-15T12:00:00Z")

    @Test
    fun parsesEnterpriseExtensionsSanOtherNamesAndPrivateCompanyOids() {
        val kp = generateEcKeyPair()
        val privateDnOid = ASN1ObjectIdentifier("1.3.6.1.4.1.99999.9.1")
        val privateExtOid = ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1.2")

        val subject = X500NameBuilder(BCStyle.INSTANCE)
            .addRDN(BCStyle.CN, "alice@corp.example")
            .addRDN(BCStyle.O, "Acme Corp")
            .addRDN(privateDnOid, "CORP-DEVICE-42")
            .build()

        val extGen = ExtensionsGenerator()
        // Key Usage
        extGen.addExtension(
            Extension.keyUsage,
            true,
            KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyEncipherment),
        )
        // Extended Key Usage including 2.5.29.37.0 (Any EKU) & 802.1X EAP over LAN
        extGen.addExtension(
            Extension.extendedKeyUsage,
            false,
            ExtendedKeyUsage(
                arrayOf(
                    KeyPurposeId.anyExtendedKeyUsage,
                    KeyPurposeId.id_kp_clientAuth,
                    KeyPurposeId.getInstance(ASN1ObjectIdentifier("1.3.6.1.5.5.7.3.14")),
                )
            ),
        )
        // SAN: DNS + IPv4 + MS UPN otherName + NAI Realm otherName
        val upnOtherName = GeneralName(
            GeneralName.otherName,
            DERSequence(
                arrayOf(
                    ASN1ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"),
                    DERTaggedObject(true, 0, DERUTF8String("alice@corp.local")),
                )
            ),
        )
        val naiRealmOtherName = GeneralName(
            GeneralName.otherName,
            DERSequence(
                arrayOf(
                    ASN1ObjectIdentifier("1.3.6.1.5.5.7.8.8"),
                    DERTaggedObject(true, 0, DERUTF8String("wifi.corp.local")),
                )
            ),
        )
        extGen.addExtension(
            Extension.subjectAlternativeName,
            false,
            GeneralNames(
                arrayOf(
                    GeneralName(GeneralName.dNSName, "device.corp.example"),
                    GeneralName(GeneralName.iPAddress, "10.20.30.40"),
                    upnOtherName,
                    naiRealmOtherName,
                )
            ),
        )
        // AIA (OCSP + CA Issuers)
        extGen.addExtension(
            Extension.authorityInfoAccess,
            false,
            AuthorityInformationAccess(
                arrayOf(
                    AccessDescription(
                        AccessDescription.id_ad_ocsp,
                        GeneralName(GeneralName.uniformResourceIdentifier, "http://ocsp.corp.example"),
                    ),
                    AccessDescription(
                        AccessDescription.id_ad_caIssuers,
                        GeneralName(GeneralName.uniformResourceIdentifier, "http://pki.corp.example/ca.cer"),
                    ),
                )
            ),
        )
        // CRL Distribution Points
        extGen.addExtension(
            Extension.cRLDistributionPoints,
            false,
            CRLDistPoint(
                arrayOf(
                    DistributionPoint(
                        DistributionPointName(
                            GeneralNames(GeneralName(GeneralName.uniformResourceIdentifier, "http://crl.corp.example/root.crl"))
                        ),
                        null,
                        null,
                    )
                )
            ),
        )
        // Certificate Policies with CPS URI
        val policySeq = DERSequence(
            PolicyQualifierInfo(
                PolicyQualifierId.id_qt_cps,
                DERIA5String("https://pki.corp.example/cps"),
            )
        )
        extGen.addExtension(
            Extension.certificatePolicies,
            false,
            CertificatePolicies(PolicyInformation(ASN1ObjectIdentifier("2.23.140.1.2.2"), policySeq)),
        )
        // MS Certificate Template v2 (1.3.6.1.4.1.311.21.7)
        extGen.addExtension(
            ASN1ObjectIdentifier("1.3.6.1.4.1.311.21.7"),
            false,
            DERSequence(
                arrayOf(
                    ASN1ObjectIdentifier("1.3.6.1.4.1.311.21.8.123.456"),
                    ASN1Integer(100),
                    ASN1Integer(2),
                )
            ),
        )
        // Private company extension with nested OCTET STRING containing UTF-8 string
        extGen.addExtension(
            privateExtOid,
            false,
            DEROctetString("tenant=eu-west-1".toByteArray(Charsets.UTF_8)),
        )

        val cert = buildSignedCert(
            subject = subject,
            issuer = subject,
            subjectKey = kp,
            issuerKey = kp,
            serial = BigInteger.valueOf(0x1A2B3CL),
            notBefore = now.minus(10, ChronoUnit.DAYS),
            notAfter = now.plus(200, ChronoUnit.DAYS),
            extensions = extGen.generate(),
        )

        val parsed = CertParser.parseCertificate(
            cert = cert,
            source = CertificateSource.KEYCHAIN,
            alias = "corp-mdm-cert",
            now = now,
        )

        assertEquals("alice@corp.example", parsed.primaryName)
        assertEquals("1A:2B:3C", parsed.serialNumberHex)
        assertEquals("1715004", parsed.serialNumberDecimal)
        assertEquals(ValidityStatus.VALID, parsed.validityStatus)
        assertTrue(parsed.isSelfSigned)
        assertEquals("EC", parsed.publicKeyAlgorithm)
        assertEquals(256, parsed.publicKeySize)
        assertEquals("secp256r1 (P-256)", parsed.publicKeyCurveOrDetail)

        // Verify Key Usage has NO trailing comma
        val ku = parsed.standardExtensions.first { it.oid == "2.5.29.15" }
        assertFalse(ku.value.endsWith(", "))
        assertEquals("Digital Signature, Key Encipherment", ku.value)

        // Verify All Extensions renders Key Usage BIT STRING instead of raw ASN1String hex
        val kuAll = parsed.allExtensions.first { it.oid == "2.5.29.15" }
        assertEquals("BIT STRING (3 bits): A0", kuAll.decodedValue)

        // Verify EKU includes Any Extended Key Usage and 802.1X EAP over LAN
        val eku = parsed.standardExtensions.first { it.oid == "2.5.29.37" }
        assertTrue(eku.value.contains("Any Extended Key Usage (2.5.29.37.0)"))
        assertTrue(eku.value.contains("EAP over LAN / 802.1X (Network Auth)"))

        // Verify SAN otherNames & IP are decoded instead of dropped
        assertEquals(4, parsed.subjectAlternativeNames.size)
        assertTrue(parsed.subjectAlternativeNames.any { it.typeLabel == "DNS" && it.value == "device.corp.example" })
        assertTrue(parsed.subjectAlternativeNames.any { it.typeLabel == "IP" && it.value == "10.20.30.40" })
        assertTrue(
            parsed.subjectAlternativeNames.any {
                it.oid == "1.3.6.1.4.1.311.20.2.3" && it.value == "alice@corp.local"
            }
        )
        assertTrue(
            parsed.subjectAlternativeNames.any {
                it.oid == "1.3.6.1.5.5.7.8.8" && it.value == "wifi.corp.local"
            }
        )

        // Verify AIA, CRL DP, Policies, and MS Template v2 decoders
        val aia = parsed.standardExtensions.first { it.oid == "1.3.6.1.5.5.7.1.1" }
        assertTrue(aia.value.contains("OCSP: http://ocsp.corp.example"))
        assertTrue(aia.value.contains("CA Issuers: http://pki.corp.example/ca.cer"))

        val cdp = parsed.standardExtensions.first { it.oid == "2.5.29.31" }
        assertTrue(cdp.value.contains("http://crl.corp.example/root.crl"))

        val pol = parsed.standardExtensions.first { it.oid == "2.5.29.32" }
        assertTrue(pol.value.contains("Organization Validated (OV)"))
        assertTrue(pol.value.contains("https://pki.corp.example/cps"))

        val msTpl = parsed.standardExtensions.first { it.oid == "1.3.6.1.4.1.311.21.7" }
        assertTrue(msTpl.value.contains("1.3.6.1.4.1.311.21.8.123.456"))
        assertTrue(msTpl.value.contains("Major Version: 100"))

        // Verify Private Enterprise OID detection in BOTH Subject DN and Extensions
        val privateDn = parsed.subjectAttributes.firstOrNull { it.oid == "1.3.6.1.4.1.99999.9.1" }
        assertNotNull(privateDn)
        assertTrue(privateDn!!.isPrivateEnterprise)
        assertEquals("99999", privateDn.enterprisePen)
        assertEquals("CORP-DEVICE-42", privateDn.value)

        val privateExt = parsed.allExtensions.first { it.oid == "1.3.6.1.4.1.99999.1.2" }
        assertTrue(privateExt.isPrivateEnterprise)
        assertEquals("99999", privateExt.enterprisePen)
        assertTrue(privateExt.decodedValue.contains("tenant=eu-west-1"))
        assertTrue(parsed.privateOidCount >= 2)
    }

    @Test
    fun parsesFullMultiCertificateChainAndVerifiesSkiAkiLinkage() {
        val rootKp = generateEcKeyPair()
        val interKp = generateEcKeyPair()
        val leafKp = generateEcKeyPair()

        val rootDn = X500Name("CN=Corp Root CA,O=Acme")
        val interDn = X500Name("CN=Corp Intermediate CA,O=Acme")
        val leafDn = X500Name("CN=vpn-client.corp.example,O=Acme")

        val rootSki = sha1(rootKp.public.encoded)
        val interSki = sha1(interKp.public.encoded)
        val leafSki = sha1(leafKp.public.encoded)

        val rootCert = buildSignedCert(
            subject = rootDn,
            issuer = rootDn,
            subjectKey = rootKp,
            issuerKey = rootKp,
            serial = BigInteger.ONE,
            notBefore = now.minus(365, ChronoUnit.DAYS),
            notAfter = now.plus(3650, ChronoUnit.DAYS),
            extensions = ExtensionsGenerator().apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(true))
                addExtension(Extension.subjectKeyIdentifier, false, SubjectKeyIdentifier(rootSki))
            }.generate(),
        )

        val interCert = buildSignedCert(
            subject = interDn,
            issuer = rootDn,
            subjectKey = interKp,
            issuerKey = rootKp,
            serial = BigInteger.TWO,
            notBefore = now.minus(180, ChronoUnit.DAYS),
            notAfter = now.plus(1800, ChronoUnit.DAYS),
            extensions = ExtensionsGenerator().apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(0))
                addExtension(Extension.subjectKeyIdentifier, false, SubjectKeyIdentifier(interSki))
                addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(rootSki))
            }.generate(),
        )

        val leafCert = buildSignedCert(
            subject = leafDn,
            issuer = interDn,
            subjectKey = leafKp,
            issuerKey = interKp,
            serial = BigInteger.TEN,
            notBefore = now.minus(5, ChronoUnit.DAYS),
            notAfter = now.plus(360, ChronoUnit.DAYS),
            extensions = ExtensionsGenerator().apply {
                addExtension(Extension.basicConstraints, false, BasicConstraints(false))
                addExtension(Extension.subjectKeyIdentifier, false, SubjectKeyIdentifier(leafSki))
                addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(interSki))
            }.generate(),
        )

        val parsedChain = CertParser.parseCertificateChain(
            chain = listOf(leafCert, interCert, rootCert),
            now = now,
        )

        assertEquals(3, parsedChain.size)
        assertEquals(ChainRole.LEAF, parsedChain[0].chainRole)
        assertEquals(ChainRole.INTERMEDIATE_CA, parsedChain[1].chainRole)
        assertEquals(ChainRole.ROOT_CA, parsedChain[2].chainRole)
        assertFalse(parsedChain[0].isSelfSigned)
        assertFalse(parsedChain[1].isSelfSigned)
        assertTrue(parsedChain[2].isSelfSigned)

        assertEquals(true, CertParser.isChainLinkMatched(parsedChain[0], parsedChain[1]))
        assertEquals(true, CertParser.isChainLinkMatched(parsedChain[1], parsedChain[2]))
    }

    @Test
    fun evaluatesValidityEdgeCasesAccurately() {
        // Expired just 2 hours ago -> MUST be EXPIRED with 0 full days (not forced to 1)
        val (expiredStatus, expiredDays, _) = CertParser.evaluateValidity(
            notBefore = now.minus(30, ChronoUnit.DAYS),
            notAfter = now.minus(2, ChronoUnit.HOURS),
            now = now,
        )
        assertEquals(ValidityStatus.EXPIRED, expiredStatus)
        assertEquals(0L, expiredDays)

        // Expired 2 days ago -> -2
        val (expiredTwoDaysStatus, expiredTwoDays, _) = CertParser.evaluateValidity(
            notBefore = now.minus(30, ChronoUnit.DAYS),
            notAfter = now.minus(2, ChronoUnit.DAYS),
            now = now,
        )
        assertEquals(ValidityStatus.EXPIRED, expiredTwoDaysStatus)
        assertEquals(-2L, expiredTwoDays)

        // Inverted window (notBefore > notAfter) -> INVALID_WINDOW
        val (invalidStatus, invalidDaysExpiry, invalidDaysValid) = CertParser.evaluateValidity(
            notBefore = now.plus(10, ChronoUnit.DAYS),
            notAfter = now.plus(5, ChronoUnit.DAYS),
            now = now,
        )
        assertEquals(ValidityStatus.INVALID_WINDOW, invalidStatus)
        assertEquals(0L, invalidDaysExpiry)
        assertEquals(0L, invalidDaysValid)

        // Not yet valid (starts in 5 days)
        val (futureStatus, _, daysUntilValid) = CertParser.evaluateValidity(
            notBefore = now.plus(5, ChronoUnit.DAYS),
            notAfter = now.plus(365, ChronoUnit.DAYS),
            now = now,
        )
        assertEquals(ValidityStatus.NOT_YET_VALID, futureStatus)
        assertEquals(5L, daysUntilValid)

        // Expiring soon (10 days left)
        val (soonStatus, soonDays, _) = CertParser.evaluateValidity(
            notBefore = now.minus(10, ChronoUnit.DAYS),
            notAfter = now.plus(10, ChronoUnit.DAYS),
            now = now,
        )
        assertEquals(ValidityStatus.EXPIRING_SOON, soonStatus)
        assertEquals(10L, soonDays)
    }

    @Test
    fun decodesAkiSerialColonHexCrlDpSubfieldsAndUserNoticeRef() {
        val kp = generateEcKeyPair()
        val dn = X500Name("CN=rfc5280.corp.example,O=Acme")
        val aki = AuthorityKeyIdentifier(
            byteArrayOf(0x01, 0x02),
            GeneralNames(GeneralName(dn)),
            BigInteger("0123ABCD", 16),
        )
        val dpName = org.bouncycastle.asn1.x509.DistributionPointName(
            org.bouncycastle.asn1.x509.DistributionPointName.NAME_RELATIVE_TO_CRL_ISSUER,
            org.bouncycastle.asn1.x500.RDN(BCStyle.CN, org.bouncycastle.asn1.DERUTF8String("SubCRL")),
        )
        val crlDp = CRLDistPoint(
            arrayOf(
                DistributionPoint(
                    dpName,
                    org.bouncycastle.asn1.x509.ReasonFlags(
                        org.bouncycastle.asn1.x509.ReasonFlags.keyCompromise or
                            org.bouncycastle.asn1.x509.ReasonFlags.cACompromise,
                    ),
                    GeneralNames(GeneralName(dn)),
                ),
            ),
        )
        val noticeRef = org.bouncycastle.asn1.x509.NoticeReference(
            "Acme PKI",
            ASN1EncodableVector().apply {
                add(ASN1Integer(BigInteger.ONE))
                add(ASN1Integer(BigInteger.valueOf(7)))
            },
        )
        val userNotice = org.bouncycastle.asn1.x509.UserNotice(noticeRef, "Internal policy notice")
        val policyInfo = PolicyInformation(
            ASN1ObjectIdentifier("1.3.6.1.4.1.99999.5.1"),
            DERSequence(
                ASN1EncodableVector().apply {
                    add(PolicyQualifierInfo(PolicyQualifierId.id_qt_unotice, userNotice))
                },
            ),
        )

        val cert = buildSignedCert(
            subject = dn,
            issuer = dn,
            subjectKey = kp,
            issuerKey = kp,
            serial = BigInteger.valueOf(7L),
            notBefore = now.minus(1, ChronoUnit.DAYS),
            notAfter = now.plus(30, ChronoUnit.DAYS),
            extensions = ExtensionsGenerator().apply {
                addExtension(Extension.authorityKeyIdentifier, false, aki)
                addExtension(Extension.cRLDistributionPoints, false, crlDp)
                addExtension(Extension.certificatePolicies, false, CertificatePolicies(policyInfo))
            }.generate(),
        )

        val parsed = CertParser.parseCertificate(
            cert = cert,
            source = CertificateSource.KEYCHAIN,
            alias = "rfc5280-subfields",
        )

        val akiExt = parsed.standardExtensions.first { it.oid == Extension.authorityKeyIdentifier.id }
        assertTrue("Expected colon-hex serial in: ${akiExt.value}", akiExt.value.contains("Serial: 01:23:AB:CD"))

        val cdpExt = parsed.standardExtensions.first { it.oid == Extension.cRLDistributionPoints.id }
        assertTrue("Expected Relative Name in: ${cdpExt.value}", cdpExt.value.contains("Relative Name: CN=SubCRL"))
        assertTrue("Expected Reasons in: ${cdpExt.value}", cdpExt.value.contains("keyCompromise"))
        assertTrue("Expected Reasons in: ${cdpExt.value}", cdpExt.value.contains("cACompromise"))
        assertTrue("Expected CRL Issuer in: ${cdpExt.value}", cdpExt.value.contains("CRL Issuer:"))

        val polExt = parsed.standardExtensions.first { it.oid == Extension.certificatePolicies.id }
        assertTrue("Expected noticeRef in: ${polExt.value}", polExt.value.contains("Acme PKI #1, 7"))
        assertTrue("Expected explicitText in: ${polExt.value}", polExt.value.contains("Internal policy notice"))
    }

    @Test
    fun chainRoleMarksNonCaCertificateAtIntermediateIndexAsOther() {
        val rootKp = generateEcKeyPair()
        val nonCaKp = generateEcKeyPair()
        val leafKp = generateEcKeyPair()

        val rootDn = X500Name("CN=Corp Root CA,O=Acme")
        val nonCaDn = X500Name("CN=Not A CA,O=Acme")
        val leafDn = X500Name("CN=leaf.corp.example,O=Acme")

        val rootCert = buildSignedCert(
            subject = rootDn,
            issuer = rootDn,
            subjectKey = rootKp,
            issuerKey = rootKp,
            serial = BigInteger.ONE,
            notBefore = now.minus(30, ChronoUnit.DAYS),
            notAfter = now.plus(365, ChronoUnit.DAYS),
            extensions = ExtensionsGenerator().apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            }.generate(),
        )
        val nonCaCert = buildSignedCert(
            subject = nonCaDn,
            issuer = rootDn,
            subjectKey = nonCaKp,
            issuerKey = rootKp,
            serial = BigInteger.TWO,
            notBefore = now.minus(30, ChronoUnit.DAYS),
            notAfter = now.plus(365, ChronoUnit.DAYS),
            extensions = ExtensionsGenerator().apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            }.generate(),
        )
        val leafCert = buildSignedCert(
            subject = leafDn,
            issuer = nonCaDn,
            subjectKey = leafKp,
            issuerKey = nonCaKp,
            serial = BigInteger.valueOf(3L),
            notBefore = now.minus(30, ChronoUnit.DAYS),
            notAfter = now.plus(365, ChronoUnit.DAYS),
            extensions = ExtensionsGenerator().apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            }.generate(),
        )

        val parsed = CertParser.parseCertificateChain(
            chain = listOf(leafCert, nonCaCert, rootCert),
            now = now,
        )

        assertEquals(ChainRole.LEAF, parsed[0].chainRole)
        assertEquals(ChainRole.OTHER, parsed[1].chainRole)
        assertEquals(ChainRole.ROOT_CA, parsed[2].chainRole)
    }

    @Test
    fun privateOidCountIncludesIssuerAttributesAndIssuerAlternativeNames() {
        val kp = generateEcKeyPair()
        val subjectDn = X500Name("CN=leaf.corp.example,O=Acme")
        val issuerDn = X500NameBuilder(BCStyle.INSTANCE)
            .addRDN(BCStyle.CN, "Corp Issuer CA")
            .addRDN(ASN1ObjectIdentifier("1.3.6.1.4.1.99999.8.1"), "ISSUER-TAG-1")
            .build()

        val ianOtherName = DERTaggedObject(
            false,
            GeneralName.otherName,
            DERSequence(
                ASN1EncodableVector().apply {
                    add(ASN1ObjectIdentifier("1.3.6.1.4.1.99999.8.2"))
                    add(DERTaggedObject(true, 0, DERUTF8String("issuer-meta")))
                },
            ),
        )
        val ian = GeneralNames(GeneralName.getInstance(ianOtherName))

        val cert = buildSignedCert(
            subject = subjectDn,
            issuer = issuerDn,
            subjectKey = kp,
            issuerKey = kp,
            serial = BigInteger.valueOf(99L),
            notBefore = now.minus(1, ChronoUnit.DAYS),
            notAfter = now.plus(30, ChronoUnit.DAYS),
            extensions = ExtensionsGenerator().apply {
                addExtension(Extension.issuerAlternativeName, false, ian)
            }.generate(),
        )

        val parsed = CertParser.parseCertificate(
            cert = cert,
            source = CertificateSource.KEYCHAIN,
            alias = "issuer-pen-test",
        )

        val privateIssuerAttr = parsed.issuerAttributes.firstOrNull { it.oid == "1.3.6.1.4.1.99999.8.1" }
        assertNotNull(privateIssuerAttr)
        assertTrue(privateIssuerAttr!!.isPrivateEnterprise)
        assertEquals("99999", privateIssuerAttr.enterprisePen)

        val privateIan = parsed.issuerAlternativeNames.firstOrNull { it.oid == "1.3.6.1.4.1.99999.8.2" }
        assertNotNull(privateIan)
        assertTrue(privateIan!!.isPrivateEnterprise)
        assertEquals("99999", privateIan.enterprisePen)

        assertEquals(2, parsed.privateOidCount)
    }

    @Test
    fun asn1ToStringGuardsAgainstDeepNestingStackOverflow() {
        var nested: org.bouncycastle.asn1.ASN1Encodable = DERUTF8String("leaf")
        repeat(25) {
            nested = DERSequence(nested)
        }
        val rendered = CertParser.asn1ToString(nested, indent = 0, depth = 0)
        assertTrue(rendered.contains("max ASN.1 depth"))
    }

    @Test
    fun asn1ToStringFormatsDerBitStringWithPadBitsAndKeyUsage() {
        // Equivalent to issue #24 example: #03020106 (padBits = 1, data = 0x06 -> 7 bits)
        assertEquals(
            "BIT STRING (7 bits): 06",
            CertParser.asn1ToString(DERBitString(byteArrayOf(0x06), 1), indent = 0, depth = 0),
        )

        // Multi-byte bit string with pad bits (2 bytes = 16 bits - 7 pad bits = 9 bits)
        assertEquals(
            "BIT STRING (9 bits): A5:80",
            CertParser.asn1ToString(
                DERBitString(byteArrayOf(0xA5.toByte(), 0x80.toByte()), 7),
                indent = 0,
                depth = 0,
            ),
        )

        // Key Usage extension (keyCertSign | cRLSign -> 0x06, 1 pad bit -> 7 bits)
        val keyUsage = KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign)
        assertEquals(
            "BIT STRING (7 bits): 06",
            CertParser.asn1ToString(keyUsage.toASN1Primitive(), indent = 0, depth = 0),
        )
    }

    @Test
    fun decodesMsNtdsSecurityExtensionBinaryAsciiAndMalformedSid() {
        val kp = generateEcKeyPair()
        val dn = X500Name("CN=sid.corp.example")

        // Binary SID: S-1-5-21-1000-2000-3000-4000 (little-endian sub-authorities)
        val binarySidBytes = java.nio.ByteBuffer.allocate(8 + 5 * 4).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply {
            put(1)
            put(5)
            put(byteArrayOf(0, 0, 0, 0, 0, 5))
            putInt(21)
            putInt(1000)
            putInt(2000)
            putInt(3000)
            putInt(4000)
        }.array()
        val asciiSidBytes = "S-1-5-21-111-222-333-444".toByteArray(Charsets.US_ASCII)
        val shortSidBytes = byteArrayOf(0x01, 0x02, 0x03)

        fun buildNtdsExt(sidBytes: ByteArray): DERSequence {
            val inner = DERSequence(
                arrayOf(
                    ASN1ObjectIdentifier("1.3.6.1.4.1.311.25.2.1"),
                    DERTaggedObject(true, 0, DEROctetString(sidBytes)),
                ),
            )
            return DERSequence(DERTaggedObject(true, 0, inner))
        }

        fun parseWithSid(bytes: ByteArray): String {
            val cert = buildSignedCert(
                subject = dn,
                issuer = dn,
                subjectKey = kp,
                issuerKey = kp,
                serial = BigInteger.ONE,
                notBefore = now.minus(1, ChronoUnit.DAYS),
                notAfter = now.plus(30, ChronoUnit.DAYS),
                extensions = ExtensionsGenerator().apply {
                    addExtension(ASN1ObjectIdentifier("1.3.6.1.4.1.311.25.2"), false, buildNtdsExt(bytes))
                }.generate(),
            )
            return CertParser.parseCertificate(cert, now = now)
                .standardExtensions.first { it.oid == "1.3.6.1.4.1.311.25.2" }.value
        }

        assertTrue(parseWithSid(binarySidBytes).contains("S-1-5-21-1000-2000-3000-4000"))
        assertTrue(parseWithSid(asciiSidBytes).contains("S-1-5-21-111-222-333-444"))
        assertTrue(parseWithSid(shortSidBytes).contains("01:02:03"))
    }

    @Test
    fun decodesNameConstraintsSubjectInfoAccessIanAndIpVariants() {
        val kp = generateEcKeyPair()
        val subjectDn = X500Name("CN=ext.corp.example")
        val issuerDn = X500Name("CN=Issuer CA,O=Acme")

        val ipv4Mask = byteArrayOf(10, 0, 0, 0, 255.toByte(), 255.toByte(), 255.toByte(), 0)
        val ipv6Addr = java.net.InetAddress.getByName("2001:db8::1").address
        val ipv6Mask = java.net.InetAddress.getByName("2001:db8::").address +
            byteArrayOf(0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()) +
            ByteArray(12)
        val oddIpBytes = byteArrayOf(0x01, 0x02, 0x03, 0x04, 0x05)

        val nc = org.bouncycastle.asn1.x509.NameConstraints(
            arrayOf(
                org.bouncycastle.asn1.x509.GeneralSubtree(GeneralName(GeneralName.dNSName, ".corp.example")),
                org.bouncycastle.asn1.x509.GeneralSubtree(GeneralName(GeneralName.iPAddress, DEROctetString(ipv4Mask))),
            ),
            arrayOf(
                org.bouncycastle.asn1.x509.GeneralSubtree(GeneralName(GeneralName.uniformResourceIdentifier, ".blocked.example")),
                org.bouncycastle.asn1.x509.GeneralSubtree(GeneralName(GeneralName.iPAddress, DEROctetString(ipv6Mask))),
            ),
        )

        val sia = AuthorityInformationAccess(
            arrayOf(
                AccessDescription(
                    ASN1ObjectIdentifier("1.3.6.1.5.5.7.48.5"),
                    GeneralName(GeneralName.uniformResourceIdentifier, "https://repo.corp.example/certs"),
                ),
                AccessDescription(
                    ASN1ObjectIdentifier("1.3.6.1.5.5.7.48.3"),
                    GeneralName(GeneralName.uniformResourceIdentifier, "https://tsa.corp.example"),
                ),
            ),
        )

        val ian = GeneralNames(
            arrayOf(
                GeneralName(GeneralName.rfc822Name, "pki@corp.example"),
                GeneralName(GeneralName.dNSName, "issuer.corp.example"),
                GeneralName(GeneralName.directoryName, issuerDn),
                GeneralName(GeneralName.registeredID, "1.3.6.1.4.1.99999.7.1"),
            ),
        )

        val san = GeneralNames(
            arrayOf(
                GeneralName(GeneralName.iPAddress, "192.168.1.10"),
                GeneralName(GeneralName.iPAddress, DEROctetString(ipv6Addr)),
                GeneralName(GeneralName.iPAddress, DEROctetString(ipv4Mask)),
                GeneralName(GeneralName.iPAddress, DEROctetString(ipv6Mask)),
                GeneralName(GeneralName.iPAddress, DEROctetString(oddIpBytes)),
            ),
        )

        val orgOnlyNotice = org.bouncycastle.asn1.x509.UserNotice(
            org.bouncycastle.asn1.x509.NoticeReference("OrgOnly", ASN1EncodableVector()),
            null as org.bouncycastle.asn1.x509.DisplayText?,
        )
        val numsOnlyNotice = org.bouncycastle.asn1.x509.UserNotice(
            org.bouncycastle.asn1.x509.NoticeReference(
                "",
                ASN1EncodableVector().apply { add(ASN1Integer(BigInteger.valueOf(42))) },
            ),
            null as org.bouncycastle.asn1.x509.DisplayText?,
        )
        val policies = CertificatePolicies(
            arrayOf(
                PolicyInformation(
                    ASN1ObjectIdentifier("1.3.6.1.4.1.99999.10.1"),
                    DERSequence(PolicyQualifierInfo(PolicyQualifierId.id_qt_unotice, orgOnlyNotice)),
                ),
                PolicyInformation(
                    ASN1ObjectIdentifier("1.3.6.1.4.1.99999.10.2"),
                    DERSequence(PolicyQualifierInfo(PolicyQualifierId.id_qt_unotice, numsOnlyNotice)),
                ),
            ),
        )

        val cert = buildSignedCert(
            subject = subjectDn,
            issuer = issuerDn,
            subjectKey = kp,
            issuerKey = kp,
            serial = BigInteger.valueOf(42),
            notBefore = now.minus(1, ChronoUnit.DAYS),
            notAfter = now.plus(30, ChronoUnit.DAYS),
            extensions = ExtensionsGenerator().apply {
                addExtension(Extension.nameConstraints, true, nc)
                addExtension(Extension.subjectInfoAccess, false, sia)
                addExtension(Extension.issuerAlternativeName, false, ian)
                addExtension(Extension.subjectAlternativeName, false, san)
                addExtension(Extension.certificatePolicies, false, policies)
            }.generate(),
        )

        val parsed = CertParser.parseCertificate(cert, now = now)

        val ncValue = parsed.standardExtensions.first { it.oid == Extension.nameConstraints.id }.value
        assertTrue(ncValue.contains("Permitted:"))
        assertTrue(ncValue.contains("DNS: .corp.example"))
        assertTrue(ncValue.contains("10.0.0.0 / 255.255.255.0"))
        assertTrue(ncValue.contains("Excluded:"))
        assertTrue(ncValue.contains("URI: .blocked.example"))
        assertTrue(ncValue.contains("2001:db8:0:0:0:0:0:0 / ffff:ffff:0:0:0:0:0:0"))

        val siaValue = parsed.standardExtensions.first { it.oid == Extension.subjectInfoAccess.id }.value
        assertTrue(siaValue.contains("CA Repository: https://repo.corp.example/certs"))
        assertTrue(siaValue.contains("Time Stamping: https://tsa.corp.example"))

        assertEquals(4, parsed.issuerAlternativeNames.size)
        assertTrue(parsed.issuerAlternativeNames.any { it.typeLabel == "Email" && it.value == "pki@corp.example" })
        assertTrue(parsed.issuerAlternativeNames.any { it.typeLabel == "DNS" && it.value == "issuer.corp.example" })
        assertTrue(parsed.issuerAlternativeNames.any { it.typeLabel == "DirName" })
        assertTrue(parsed.issuerAlternativeNames.any { it.typeLabel == "RID" && it.isPrivateEnterprise })

        val ips = parsed.subjectAlternativeNames.map { it.value }
        assertTrue(ips.contains("192.168.1.10"))
        assertTrue(ips.contains("2001:db8:0:0:0:0:0:1"))
        assertTrue(ips.contains("10.0.0.0 / 255.255.255.0"))
        assertTrue(ips.contains("2001:db8:0:0:0:0:0:0 / ffff:ffff:0:0:0:0:0:0"))
        assertTrue(ips.contains("01:02:03:04:05"))

        val polValue = parsed.standardExtensions.first { it.oid == Extension.certificatePolicies.id }.value
        assertTrue("Expected OrgOnly in: $polValue", polValue.contains("Ref: OrgOnly"))
        assertTrue("Expected #42 in: $polValue", polValue.contains("Ref: #42"))
    }

    @Test
    fun isChainLinkMatchedCoversMismatchAndMissingIdentifiers() {
        val kp = generateEcKeyPair()
        val dn = X500Name("CN=link.corp.example")

        fun parseWithIds(ski: ByteArray?, aki: ByteArray?) = CertParser.parseCertificate(
            cert = buildSignedCert(
                subject = dn,
                issuer = dn,
                subjectKey = kp,
                issuerKey = kp,
                serial = BigInteger.ONE,
                notBefore = now.minus(1, ChronoUnit.DAYS),
                notAfter = now.plus(30, ChronoUnit.DAYS),
                extensions = ExtensionsGenerator().apply {
                    ski?.let { addExtension(Extension.subjectKeyIdentifier, false, SubjectKeyIdentifier(it)) }
                    aki?.let { addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(it)) }
                }.let { if (it.isEmpty) null else it.generate() },
            ),
            now = now,
        )

        val childA = parseWithIds(ski = byteArrayOf(1), aki = byteArrayOf(0xAA.toByte(), 0xBB.toByte()))
        val parentMatch = parseWithIds(ski = byteArrayOf(0xAA.toByte(), 0xBB.toByte()), aki = null)
        val parentMismatch = parseWithIds(ski = byteArrayOf(0xCC.toByte(), 0xDD.toByte()), aki = null)
        val noAkiChild = parseWithIds(ski = byteArrayOf(1), aki = null)
        val noSkiParent = parseWithIds(ski = null, aki = null)

        assertEquals(true, CertParser.isChainLinkMatched(childA, parentMatch))
        assertEquals(false, CertParser.isChainLinkMatched(childA, parentMismatch))
        assertNull(CertParser.isChainLinkMatched(noAkiChild, parentMatch))
        assertNull(CertParser.isChainLinkMatched(childA, noSkiParent))
    }

    @Test
    fun malformedAndLargeExtensionsAreIsolatedGracefully() {
        val kp = generateEcKeyPair()
        val dn = X500Name("CN=malformed.corp.example")
        val largePayload = ByteArray(4096) { (it % 251).toByte() }
        val nonDerUtf8 = "plain-text-not-der".toByteArray(Charsets.UTF_8)
        val nonDerBinary = byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0xFD.toByte())

        val cert = buildSignedCert(
            subject = dn,
            issuer = dn,
            subjectKey = kp,
            issuerKey = kp,
            serial = BigInteger.valueOf(77),
            notBefore = now.minus(1, ChronoUnit.DAYS),
            notAfter = now.plus(30, ChronoUnit.DAYS),
            extensions = ExtensionsGenerator().apply {
                addExtension(Extension.extendedKeyUsage, false, byteArrayOf(0x30, 0x05, 0x01))
                addExtension(ASN1ObjectIdentifier("1.3.6.1.4.1.99999.2.1"), false, nonDerUtf8)
                addExtension(ASN1ObjectIdentifier("1.3.6.1.4.1.99999.2.2"), false, nonDerBinary)
                addExtension(ASN1ObjectIdentifier("1.3.6.1.4.1.99999.2.3"), false, DEROctetString(largePayload))
            }.generate(),
        )

        val parsed = CertParser.parseCertificate(cert, now = now)
        val ekuStd = parsed.standardExtensions.first { it.oid == Extension.extendedKeyUsage.id }
        assertTrue("Expected Parse error, got: ${ekuStd.value}", ekuStd.value.startsWith("Parse error:"))

        val utf8Ext = parsed.allExtensions.first { it.oid == "1.3.6.1.4.1.99999.2.1" }
        assertTrue(utf8Ext.decodedValue.contains("plain-text-not-der"))

        val binExt = parsed.allExtensions.first { it.oid == "1.3.6.1.4.1.99999.2.2" }
        assertTrue(binExt.decodedValue.contains("not valid DER ASN.1"))

        val bigExt = parsed.allExtensions.first { it.oid == "1.3.6.1.4.1.99999.2.3" }
        assertTrue(bigExt.decodedValue.contains("4096B"))
    }

    // ── Pure bcprov + JDK X.509 v3 Test Certificate Builder ───────────

    private fun generateEcKeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"))
        return gen.generateKeyPair()
    }

    private fun buildSignedCert(
        subject: X500Name,
        issuer: X500Name,
        subjectKey: KeyPair,
        issuerKey: KeyPair,
        serial: BigInteger,
        notBefore: Instant,
        notAfter: Instant,
        extensions: org.bouncycastle.asn1.x509.Extensions?,
    ): X509Certificate {
        val sigAlgId = AlgorithmIdentifier(ASN1ObjectIdentifier("1.2.840.10045.4.3.2")) // ecdsa-with-SHA256
        val tbsGen = V3TBSCertificateGenerator()
        tbsGen.setSerialNumber(ASN1Integer(serial))
        tbsGen.setSignature(sigAlgId)
        tbsGen.setIssuer(issuer)
        tbsGen.setStartDate(Time(Date.from(notBefore)))
        tbsGen.setEndDate(Time(Date.from(notAfter)))
        tbsGen.setSubject(subject)
        tbsGen.setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(subjectKey.public.encoded))
        extensions?.let { tbsGen.setExtensions(it) }

        val tbs = tbsGen.generateTBSCertificate()
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(issuerKey.private)
        signer.update(tbs.encoded)
        val sigBytes = signer.sign()

        val certVec = ASN1EncodableVector().apply {
            add(tbs)
            add(sigAlgId)
            add(DERBitString(sigBytes))
        }
        val derCert = DERSequence(certVec).encoded
        val factory = CertificateFactory.getInstance("X.509")
        return factory.generateCertificate(ByteArrayInputStream(derCert)) as X509Certificate
    }

    private fun sha1(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-1").digest(bytes)
}
