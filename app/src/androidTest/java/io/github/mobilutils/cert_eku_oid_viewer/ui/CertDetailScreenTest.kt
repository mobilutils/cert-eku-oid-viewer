package io.github.mobilutils.cert_eku_oid_viewer.ui

import android.app.Application
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.github.mobilutils.cert_eku_oid_viewer.R
import io.github.mobilutils.cert_eku_oid_viewer.data.CaCategory
import io.github.mobilutils.cert_eku_oid_viewer.data.InstalledCaCatalog
import io.github.mobilutils.cert_eku_oid_viewer.data.TrustedCaRepository
import io.github.mobilutils.cert_eku_oid_viewer.data.TrustedCaSummary
import io.github.mobilutils.cert_eku_oid_viewer.model.CertificateSource
import io.github.mobilutils.cert_eku_oid_viewer.model.ParsedCertificate
import io.github.mobilutils.cert_eku_oid_viewer.model.ValidityStatus
import io.github.mobilutils.cert_eku_oid_viewer.parser.CertParser
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.CertificateViewerTheme
import io.github.mobilutils.cert_eku_oid_viewer.viewmodel.CertViewModel
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.ExtensionsGenerator
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
import org.junit.Assert.assertNotNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Date

@RunWith(AndroidJUnit4::class)
class CertDetailScreenTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    @Test
    fun idleScreenRendersActionsAndExpandsAdvancedOptions() {
        val viewModel = CertViewModel(app, emptyRepo())
        var pickerHints: KeyChainPickerHints? = null

        composeRule.setContent {
            CertificateViewerTheme {
                CertDetailScreen(
                    viewModel = viewModel,
                    onLaunchKeyChainPicker = { hints -> pickerHints = hints },
                )
            }
        }

        composeRule.onNodeWithText(app.getString(R.string.action_select_keychain_cert))
            .assertIsDisplayed()
            .performClick()
        assertNotNull(pickerHints)

        composeRule.onNodeWithText(app.getString(R.string.action_browse_trusted_cas))
            .assertIsDisplayed()

        composeRule.onNodeWithText(app.getString(R.string.home_advanced_options))
            .performClick()

        composeRule.onNodeWithText(app.getString(R.string.home_alias_input_label))
            .performTextInput("corp-wifi-cert")

        composeRule.onNodeWithText(app.getString(R.string.home_fetch_alias_direct))
            .assertIsEnabled()
    }

    @Test
    fun detailScreenRendersCertificateSearchAndPrivateOidFilter() {
        val parsed = buildSampleParsedCert(
            alias = "user:corp-mdm",
            cn = "device.corp.example",
            includePrivateOid = true,
        )
        val viewModel = CertViewModel(app, singleCertRepo(parsed))

        composeRule.setContent {
            CertificateViewerTheme {
                CertDetailScreen(
                    viewModel = viewModel,
                    onLaunchKeyChainPicker = {},
                )
            }
        }

        composeRule.runOnIdle { viewModel.selectTrustedCa("user:corp-mdm") }
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("device.corp.example").fetchSemanticsNodes().isNotEmpty()
        }

        composeRule.onAllNodesWithText("device.corp.example").onFirst().assertIsDisplayed()
        composeRule.onNodeWithText("1 Private OID").assertIsDisplayed().performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText(app.getString(R.string.section_all_extensions)).assertIsDisplayed()
        composeRule.onNodeWithText("1.3.6.1.4.1.32473.1.1").assertIsDisplayed()
    }

    @Test
    fun detailScreenTogglesExpandCollapseAllAndShowsNoMatchMessage() {
        val parsed = buildSampleParsedCert(
            alias = "user:expand-test",
            cn = "expand.corp.example",
            includePrivateOid = true,
        )
        val viewModel = CertViewModel(app, singleCertRepo(parsed))

        composeRule.setContent {
            CertificateViewerTheme {
                CertDetailScreen(
                    viewModel = viewModel,
                    onLaunchKeyChainPicker = {},
                )
            }
        }

        composeRule.runOnIdle { viewModel.selectTrustedCa("user:expand-test") }
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("expand.corp.example").fetchSemanticsNodes().isNotEmpty()
        }

        composeRule.onNodeWithContentDescription(app.getString(R.string.action_expand_all))
            .assertIsDisplayed()
            .performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithContentDescription(app.getString(R.string.action_collapse_all))
            .assertIsDisplayed()
            .performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithContentDescription(app.getString(R.string.search_oids_placeholder))
            .performTextInput("zzzz-no-match-999")
        composeRule.waitForIdle()

        composeRule.onNodeWithText(app.getString(R.string.no_matching_fields, "zzzz-no-match-999"))
            .assertIsDisplayed()
    }

    @Test
    fun errorScreenShowsReturnToPreviousButtonAndRestoresCert() {
        val validCert = buildSampleParsedCert(
            alias = "user:valid-ca",
            cn = "Corp Valid Root",
            includePrivateOid = false,
        )
        val repo = object : TrustedCaRepository {
            override suspend fun loadCatalog(): InstalledCaCatalog =
                InstalledCaCatalog(emptyList(), emptyList())

            override suspend fun loadFullCertificate(alias: String): ParsedCertificate? =
                if (alias == "user:valid-ca") validCert else null
        }
        val viewModel = CertViewModel(app, repo)

        composeRule.setContent {
            CertificateViewerTheme {
                CertDetailScreen(
                    viewModel = viewModel,
                    onLaunchKeyChainPicker = {},
                )
            }
        }

        composeRule.runOnIdle { viewModel.selectTrustedCa("user:valid-ca") }
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("Corp Valid Root").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onAllNodesWithText("Corp Valid Root").onFirst().assertIsDisplayed()

        composeRule.runOnIdle { viewModel.selectTrustedCa("user:missing") }
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText(app.getString(R.string.error_title)).fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText(app.getString(R.string.error_title)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.action_return_previous_cert))
            .assertIsDisplayed()
            .performClick()

        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("Corp Valid Root").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onAllNodesWithText("Corp Valid Root").onFirst().assertIsDisplayed()
    }

    @Test
    fun trustedCaSheetRetriesOnErrorAndDefaultsToSystemTabWhenUserEmpty() {
        var attempts = 0
        val repo = object : TrustedCaRepository {
            override suspend fun loadCatalog(): InstalledCaCatalog {
                attempts++
                if (attempts == 1) {
                    throw IllegalStateException("KeyStore timeout")
                }
                return InstalledCaCatalog(
                    userAndMdmCas = emptyList(),
                    systemCas = listOf(
                        TrustedCaSummary(
                            alias = "system:demo",
                            category = CaCategory.SYSTEM,
                            commonName = "Demo System Root CA",
                            organization = "Demo Trust",
                            issuerName = "Demo System Root CA",
                            notAfter = Instant.now().plus(365, ChronoUnit.DAYS),
                            validityStatus = ValidityStatus.VALID,
                            sha256Short = "AA:BB:CC:DD",
                        ),
                    ),
                )
            }

            override suspend fun loadFullCertificate(alias: String): ParsedCertificate? = null
        }
        val viewModel = CertViewModel(app, repo)

        composeRule.setContent {
            CertificateViewerTheme {
                CertDetailScreen(
                    viewModel = viewModel,
                    onLaunchKeyChainPicker = {},
                )
            }
        }

        composeRule.onNodeWithText(app.getString(R.string.action_browse_trusted_cas)).performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText(app.getString(R.string.action_retry)).fetchSemanticsNodes().isNotEmpty()
        }

        composeRule.onNodeWithText(app.getString(R.string.action_retry))
            .assertIsDisplayed()
            .performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("Demo System Root CA").fetchSemanticsNodes().isNotEmpty()
        }

        composeRule.onNodeWithText("Demo System Root CA").assertIsDisplayed()
    }

    private fun emptyRepo() = object : TrustedCaRepository {
        override suspend fun loadCatalog(): InstalledCaCatalog =
            InstalledCaCatalog(emptyList(), emptyList())

        override suspend fun loadFullCertificate(alias: String): ParsedCertificate? = null
    }

    private fun singleCertRepo(cert: ParsedCertificate) = object : TrustedCaRepository {
        override suspend fun loadCatalog(): InstalledCaCatalog =
            InstalledCaCatalog(emptyList(), emptyList())

        override suspend fun loadFullCertificate(alias: String): ParsedCertificate? = cert
    }

    private fun buildSampleParsedCert(
        alias: String,
        cn: String,
        includePrivateOid: Boolean,
    ): ParsedCertificate {
        val kp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val sigAlgId = AlgorithmIdentifier(ASN1ObjectIdentifier("1.2.840.10045.4.3.2"))
        val dn = X500Name("CN=$cn,O=Acme Corp")
        val now = Instant.now()
        val extGen = ExtensionsGenerator()
        if (includePrivateOid) {
            extGen.addExtension(
                ASN1ObjectIdentifier("1.3.6.1.4.1.32473.1.1"),
                false,
                DEROctetString("mdm-profile=prod".toByteArray(Charsets.UTF_8)),
            )
        }
        val tbs = V3TBSCertificateGenerator().apply {
            setSerialNumber(ASN1Integer(BigInteger.valueOf(1234L)))
            setSignature(sigAlgId)
            setIssuer(dn)
            setStartDate(Time(Date.from(now.minus(5, ChronoUnit.DAYS))))
            setEndDate(Time(Date.from(now.plus(365, ChronoUnit.DAYS))))
            setSubject(dn)
            setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(kp.public.encoded))
            if (includePrivateOid) {
                setExtensions(extGen.generate())
            }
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
        val x509 = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        return CertParser.parseCertificate(
            cert = x509,
            source = CertificateSource.CA_USER_OR_MDM,
            alias = alias,
            now = now,
        )
    }
}
