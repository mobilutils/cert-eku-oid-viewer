package io.github.mobilutils.cert_eku_oid_viewer.data

import io.github.mobilutils.cert_eku_oid_viewer.model.CertificateSource
import kotlinx.coroutines.test.runTest
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.io.OutputStream
import java.math.BigInteger
import java.security.Key
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.KeyStoreSpi
import java.security.Signature
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Collections
import java.util.Date
import java.util.Enumeration

class InstalledCaRepositoryTest {

    @Test
    fun emptyKeyStoreReturnsEmptyCatalog() = runTest {
        val repo = InstalledCaRepository { fakeKeyStore(emptyMap()) }

        val catalog = repo.loadCatalog()
        assertTrue(catalog.userAndMdmCas.isEmpty())
        assertTrue(catalog.systemCas.isEmpty())
        assertNull(repo.loadFullCertificate("user:missing"))
    }

    @Test
    fun partitionsSortsIsolatesMalformedEntriesAndLoadsFullCertificates() = runTest {
        val userZebra = createCert("CN=Zebra MDM CA,O=Acme Corp")
        val userAlpha = createCert("O=alpha Org CA")
        val sysBeta = createCert("OU=Beta System Unit")
        val sysRoot = createCert("CN=Alpha Root CA,O=Root Org")

        val entries = linkedMapOf<String, () -> Certificate?>(
            "user:zebra" to { userZebra },
            "user:alpha" to { userAlpha },
            "user:broken" to { throw IllegalStateException("corrupt OEM cert") },
            "system:beta" to { sysBeta },
            "system:root" to { sysRoot },
            "system:null" to { null },
        )

        val repo = InstalledCaRepository { fakeKeyStore(entries) }
        val catalog = repo.loadCatalog()

        // User/MDM entries sorted case-insensitively with broken alias skipped.
        assertEquals(listOf("user:alpha", "user:zebra"), catalog.userAndMdmCas.map { it.alias })
        assertEquals(listOf("alpha Org CA", "Zebra MDM CA"), catalog.userAndMdmCas.map { it.commonName })
        assertEquals(CaCategory.USER_OR_MDM, catalog.userAndMdmCas[0].category)
        assertNull(catalog.userAndMdmCas[0].organization) // same as displayName -> suppressed
        assertEquals("Acme Corp", catalog.userAndMdmCas[1].organization)
        assertTrue(catalog.userAndMdmCas[1].sha256Short.isNotEmpty())

        // System entries sorted case-insensitively with null alias skipped.
        assertEquals(listOf("system:root", "system:beta"), catalog.systemCas.map { it.alias })
        assertEquals(listOf("Alpha Root CA", "Beta System Unit"), catalog.systemCas.map { it.commonName })
        assertEquals(CaCategory.SYSTEM, catalog.systemCas[0].category)

        // Full certificate source reflects alias prefix.
        val parsedUser = repo.loadFullCertificate("user:zebra")
        assertNotNull(parsedUser)
        assertEquals(CertificateSource.CA_USER_OR_MDM, parsedUser!!.source)
        assertEquals("Zebra MDM CA", parsedUser.primaryName)

        val parsedSystem = repo.loadFullCertificate("system:root")
        assertNotNull(parsedSystem)
        assertEquals(CertificateSource.CA_SYSTEM, parsedSystem!!.source)
        assertEquals("Alpha Root CA", parsedSystem.primaryName)

        assertNull(repo.loadFullCertificate("system:missing"))
    }

    private fun fakeKeyStore(entries: Map<String, () -> Certificate?>): KeyStore {
        val spi = object : KeyStoreSpi() {
            override fun engineGetKey(alias: String?, password: CharArray?): Key? = null
            override fun engineGetCertificateChain(alias: String?): Array<Certificate>? = null
            override fun engineGetCertificate(alias: String?): Certificate? = entries[alias]?.invoke()
            override fun engineGetCreationDate(alias: String?): Date? = null
            override fun engineSetKeyEntry(alias: String?, key: Key?, password: CharArray?, chain: Array<Certificate>?) = Unit
            override fun engineSetKeyEntry(alias: String?, key: ByteArray?, chain: Array<Certificate>?) = Unit
            override fun engineSetCertificateEntry(alias: String?, cert: Certificate?) = Unit
            override fun engineDeleteEntry(alias: String?) = Unit
            override fun engineAliases(): Enumeration<String> = Collections.enumeration(entries.keys)
            override fun engineContainsAlias(alias: String?): Boolean = entries.containsKey(alias)
            override fun engineSize(): Int = entries.size
            override fun engineIsKeyEntry(alias: String?): Boolean = false
            override fun engineIsCertificateEntry(alias: String?): Boolean = entries.containsKey(alias)
            override fun engineGetCertificateAlias(cert: Certificate?): String? = null
            override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit
            override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
        }
        return object : KeyStore(spi, null, "FakeAndroidCAStore") {}.apply { load(null, null) }
    }

    private fun createCert(dnString: String): X509Certificate {
        val kp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val sigAlgId = AlgorithmIdentifier(ASN1ObjectIdentifier("1.2.840.10045.4.3.2"))
        val dn = X500Name(dnString)
        val now = Instant.now()
        val tbs = V3TBSCertificateGenerator().apply {
            setSerialNumber(ASN1Integer(BigInteger.ONE))
            setSignature(sigAlgId)
            setIssuer(dn)
            setStartDate(Time(Date.from(now.minus(10, ChronoUnit.DAYS))))
            setEndDate(Time(Date.from(now.plus(365, ChronoUnit.DAYS))))
            setSubject(dn)
            setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(kp.public.encoded))
        }.generateTBSCertificate()
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(kp.private)
            update(tbs.encoded)
        }.sign()
        val der = DERSequence(
            ASN1EncodableVector().apply {
                add(tbs)
                add(sigAlgId)
                add(DERBitString(sig))
            },
        ).encoded
        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }
}
