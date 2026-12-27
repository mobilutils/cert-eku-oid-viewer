package io.github.mobilutils.cert_eku_oid_viewer.viewmodel

import io.github.mobilutils.cert_eku_oid_viewer.R
import io.github.mobilutils.cert_eku_oid_viewer.data.CaCategory
import io.github.mobilutils.cert_eku_oid_viewer.data.EnterpriseProfileState
import io.github.mobilutils.cert_eku_oid_viewer.data.InstalledCaCatalog
import io.github.mobilutils.cert_eku_oid_viewer.data.TrustedCaRepository
import io.github.mobilutils.cert_eku_oid_viewer.data.TrustedCaSummary
import io.github.mobilutils.cert_eku_oid_viewer.model.CertificateSource
import io.github.mobilutils.cert_eku_oid_viewer.model.ChainRole
import io.github.mobilutils.cert_eku_oid_viewer.model.ParsedCertificate
import io.github.mobilutils.cert_eku_oid_viewer.model.ValidityStatus
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestWatcher
import org.junit.runner.Description
import java.security.cert.X509Certificate
import java.time.Instant

@OptIn(ExperimentalCoroutinesApi::class)
class CertViewModelTest {

    @get:Rule
    val mainDispatcherRule = MainDispatcherRule()

    @Test
    fun rapidLoadCertificateByAliasCancelsPriorJobAndLatestWins() = runTest {
        val firstGate = CompletableDeferred<List<X509Certificate>?>()
        val secondGate = CompletableDeferred<List<X509Certificate>?>()
        var firstCancelled = false

        val viewModel = createViewModel(
            keyChainLoader = { alias ->
                try {
                    when (alias) {
                        "first" -> firstGate.await()
                        "second" -> secondGate.await()
                        else -> null
                    }
                } finally {
                    if (alias == "first") firstCancelled = true
                }
            },
            parseChain = { _, alias -> listOf(fakeCert(alias = alias)) },
        )

        viewModel.loadCertificateByAlias("first")
        advanceUntilIdle()
        assertEquals(CertViewState.Loading, viewModel.state.value)

        viewModel.loadCertificateByAlias("second")
        advanceUntilIdle()
        assertTrue("Expected first KeyChain load job to be cancelled", firstCancelled)

        secondGate.complete(listOf(stubX509()))
        advanceUntilIdle()

        // Even if the older deferred resolves afterward, the state stays on "second".
        firstGate.complete(listOf(stubX509()))
        advanceUntilIdle()

        val state = viewModel.state.value as CertViewState.Success
        assertEquals("second", state.selectedCert.alias)
    }

    @Test
    fun rapidSelectTrustedCaCancelsPriorJobAndLatestWins() = runTest {
        val firstGate = CompletableDeferred<ParsedCertificate?>()
        val secondGate = CompletableDeferred<ParsedCertificate?>()
        var firstCancelled = false

        val fakeRepo = object : TrustedCaRepository {
            override suspend fun loadCatalog(): InstalledCaCatalog =
                InstalledCaCatalog(emptyList(), emptyList())

            override suspend fun loadFullCertificate(alias: String): ParsedCertificate? {
                return try {
                    when (alias) {
                        "ca-old" -> firstGate.await()
                        "ca-new" -> secondGate.await()
                        else -> null
                    }
                } finally {
                    if (alias == "ca-old") firstCancelled = true
                }
            }
        }

        val viewModel = createViewModel(caRepository = fakeRepo)

        viewModel.selectTrustedCa("ca-old")
        advanceUntilIdle()
        assertEquals(CertViewState.Loading, viewModel.state.value)

        viewModel.selectTrustedCa("ca-new")
        advanceUntilIdle()
        assertTrue("Expected prior CA load job to be cancelled", firstCancelled)

        secondGate.complete(fakeCert(alias = "ca-new", source = CertificateSource.CA_SYSTEM))
        advanceUntilIdle()

        firstGate.complete(fakeCert(alias = "ca-old", source = CertificateSource.CA_USER_OR_MDM))
        advanceUntilIdle()

        val state = viewModel.state.value as CertViewState.Success
        assertEquals("ca-new", state.selectedCert.alias)
    }

    @Test
    fun rapidRefreshInstalledCasCancelsPriorJobAndLatestCatalogWins() = runTest {
        val firstGate = CompletableDeferred<InstalledCaCatalog>()
        val secondGate = CompletableDeferred<InstalledCaCatalog>()
        var loadCount = 0
        var firstCancelled = false

        val fakeRepo = object : TrustedCaRepository {
            override suspend fun loadCatalog(): InstalledCaCatalog {
                val call = ++loadCount
                return try {
                    if (call == 1) firstGate.await() else secondGate.await()
                } finally {
                    if (call == 1) firstCancelled = true
                }
            }

            override suspend fun loadFullCertificate(alias: String): ParsedCertificate? = null
        }

        val viewModel = createViewModel(caRepository = fakeRepo)
        viewModel.refreshInstalledCas()
        advanceUntilIdle()
        assertEquals(CaSheetState.Loading, viewModel.caSheetState.value)

        viewModel.refreshInstalledCas()
        advanceUntilIdle()
        assertTrue("Expected prior CA catalog job to be cancelled", firstCancelled)

        val newCatalog = InstalledCaCatalog(
            userAndMdmCas = listOf(fakeCaSummary("user:new")),
            systemCas = emptyList(),
        )
        secondGate.complete(newCatalog)
        advanceUntilIdle()

        firstGate.complete(
            InstalledCaCatalog(
                userAndMdmCas = listOf(fakeCaSummary("user:stale")),
                systemCas = emptyList(),
            ),
        )
        advanceUntilIdle()

        val state = viewModel.caSheetState.value as CaSheetState.Loaded
        assertEquals(listOf("user:new"), state.catalog.userAndMdmCas.map { it.alias })
    }

    @Test
    fun closeCaSheetCancelsInFlightCatalogLoadAndResetsToIdle() = runTest {
        val gate = CompletableDeferred<InstalledCaCatalog>()
        var cancelled = false

        val fakeRepo = object : TrustedCaRepository {
            override suspend fun loadCatalog(): InstalledCaCatalog {
                return try {
                    gate.await()
                } finally {
                    cancelled = true
                }
            }

            override suspend fun loadFullCertificate(alias: String): ParsedCertificate? = null
        }

        val viewModel = createViewModel(caRepository = fakeRepo)
        viewModel.openCaSheet()
        advanceUntilIdle()
        assertTrue(viewModel.caSheetVisible.value)
        assertEquals(CaSheetState.Loading, viewModel.caSheetState.value)

        viewModel.closeCaSheet()
        advanceUntilIdle()
        assertFalse(viewModel.caSheetVisible.value)
        assertTrue("Expected in-flight CA catalog job to be cancelled on close", cancelled)
        assertEquals(CaSheetState.Idle, viewModel.caSheetState.value)
    }

    @Test
    fun clearToHomeCancelsInFlightCertLoad() = runTest {
        val gate = CompletableDeferred<List<X509Certificate>?>()
        var cancelled = false

        val viewModel = createViewModel(
            keyChainLoader = {
                try {
                    gate.await()
                } finally {
                    cancelled = true
                }
            },
            parseChain = { _, alias -> listOf(fakeCert(alias = alias)) },
        )

        viewModel.loadCertificateByAlias("slow")
        advanceUntilIdle()
        assertEquals(CertViewState.Loading, viewModel.state.value)

        viewModel.clearToHome()
        advanceUntilIdle()
        assertTrue("Expected in-flight cert load to be cancelled on clearToHome", cancelled)
        assertEquals(CertViewState.Idle, viewModel.state.value)

        gate.complete(listOf(stubX509()))
        advanceUntilIdle()
        assertEquals(CertViewState.Idle, viewModel.state.value)
    }

    @Test
    fun failedLoadPreservesPreviousSuccessAcrossCancelledInterimLoadAndRestores() = runTest {
        val interimGate = CompletableDeferred<List<X509Certificate>?>()

        val viewModel = createViewModel(
            keyChainLoader = { alias ->
                when (alias) {
                    "good" -> listOf(stubX509())
                    "slow" -> interimGate.await()
                    "denied" -> throw SecurityException("denied")
                    else -> emptyList()
                }
            },
            parseChain = { _, alias -> listOf(fakeCert(alias = alias)) },
        )

        viewModel.loadCertificateByAlias("good")
        advanceUntilIdle()
        val initialSuccess = viewModel.state.value as CertViewState.Success
        assertEquals("good", initialSuccess.selectedCert.alias)

        // Start a slow load and immediately replace it with a failing load.
        viewModel.loadCertificateByAlias("slow")
        advanceUntilIdle()
        viewModel.loadCertificateByAlias("denied")
        advanceUntilIdle()

        val errorState = viewModel.state.value as CertViewState.Error
        assertEquals(initialSuccess, errorState.previousSuccess)

        viewModel.restorePreviousSuccess()
        assertEquals(initialSuccess, viewModel.state.value)

        // Clearing to home drops previousSuccess so a later error does not offer the old cert.
        viewModel.clearToHome()
        viewModel.loadCertificateByAlias("missing")
        advanceUntilIdle()
        val afterClearError = viewModel.state.value as CertViewState.Error
        assertNull(afterClearError.previousSuccess)
    }

    @Test
    fun failedCaSelectionPreservesPreviousSuccessAndRestores() = runTest {
        val fakeRepo = object : TrustedCaRepository {
            override suspend fun loadCatalog(): InstalledCaCatalog =
                InstalledCaCatalog(emptyList(), emptyList())

            override suspend fun loadFullCertificate(alias: String): ParsedCertificate? {
                return when (alias) {
                    "ca-good" -> fakeCert(alias = "ca-good", source = CertificateSource.CA_USER_OR_MDM)
                    "ca-missing" -> null
                    else -> throw IllegalStateException("corrupt")
                }
            }
        }

        val viewModel = createViewModel(caRepository = fakeRepo)
        viewModel.selectTrustedCa("ca-good")
        advanceUntilIdle()
        val initialSuccess = viewModel.state.value as CertViewState.Success

        viewModel.selectTrustedCa("ca-missing")
        advanceUntilIdle()
        val missingError = viewModel.state.value as CertViewState.Error
        assertEquals(initialSuccess, missingError.previousSuccess)

        viewModel.selectTrustedCa("ca-corrupt")
        advanceUntilIdle()
        val corruptError = viewModel.state.value as CertViewState.Error
        assertEquals(initialSuccess, corruptError.previousSuccess)

        viewModel.restorePreviousSuccess()
        assertEquals(initialSuccess, viewModel.state.value)
    }

    @Test
    fun selectChainIndexValidatesBoundsAndUpdatesState() = runTest {
        val cert0 = fakeCert(alias = "leaf")
        val cert1 = fakeCert(alias = "intermediate")
        val cert2 = fakeCert(alias = "root")

        val viewModel = createViewModel(
            keyChainLoader = { listOf(stubX509(), stubX509(), stubX509()) },
            parseChain = { _, _ -> listOf(cert0, cert1, cert2) },
        )

        // No-op when Idle.
        viewModel.selectChainIndex(1)
        assertEquals(CertViewState.Idle, viewModel.state.value)

        viewModel.loadCertificateByAlias("chain")
        advanceUntilIdle()
        assertEquals(0, (viewModel.state.value as CertViewState.Success).selectedIndex)

        viewModel.selectChainIndex(2)
        assertEquals(2, (viewModel.state.value as CertViewState.Success).selectedIndex)
        assertEquals("root", (viewModel.state.value as CertViewState.Success).selectedCert.alias)

        // Out-of-bounds indices are ignored.
        viewModel.selectChainIndex(-1)
        viewModel.selectChainIndex(3)
        assertEquals(2, (viewModel.state.value as CertViewState.Success).selectedIndex)
    }

    @Test
    fun onKeyChainAliasResultBlankPreservesSuccessRestoresLoadingAndReportsDisallow() = runTest {
        var disallowCredentials = false
        val slowGate = CompletableDeferred<List<X509Certificate>?>()
        var slowCancelled = false

        val viewModel = createViewModel(
            keyChainLoader = { alias ->
                when (alias) {
                    "good" -> listOf(stubX509())
                    "slow" -> try {
                        slowGate.await()
                    } finally {
                        slowCancelled = true
                    }
                    "fail" -> emptyList()
                    else -> null
                }
            },
            parseChain = { _, alias -> listOf(fakeCert(alias = alias)) },
            profileStateProvider = { EnterpriseProfileState(disallowConfigCredentials = disallowCredentials) },
        )

        // Blank alias on Idle stays Idle and sets info message when MDM restricts credentials.
        disallowCredentials = true
        viewModel.refreshProfileState()
        viewModel.onKeyChainAliasResult(null)
        advanceUntilIdle()
        assertEquals(CertViewState.Idle, viewModel.state.value)
        assertEquals("disallow", viewModel.infoMessage.value)
        viewModel.dismissInfoMessage()
        assertNull(viewModel.infoMessage.value)

        // Blank alias while viewing Success preserves Success.
        disallowCredentials = false
        viewModel.refreshProfileState()
        viewModel.onKeyChainAliasResult("good")
        advanceUntilIdle()
        val success = viewModel.state.value as CertViewState.Success
        viewModel.onKeyChainAliasResult("   ")
        advanceUntilIdle()
        assertEquals(success, viewModel.state.value)
        assertNull(viewModel.infoMessage.value)

        // Blank alias while Loading cancels in-flight load and restores lastKnownSuccess.
        viewModel.loadCertificateByAlias("slow")
        advanceUntilIdle()
        assertEquals(CertViewState.Loading, viewModel.state.value)
        viewModel.onKeyChainAliasResult(null)
        advanceUntilIdle()
        assertTrue("Expected in-flight load to be cancelled on blank alias", slowCancelled)
        assertEquals(success, viewModel.state.value)

        // Blank alias while Error returns to Idle and clears previousSuccess.
        viewModel.loadCertificateByAlias("fail")
        advanceUntilIdle()
        assertTrue(viewModel.state.value is CertViewState.Error)
        viewModel.onKeyChainAliasResult("")
        advanceUntilIdle()
        assertEquals(CertViewState.Idle, viewModel.state.value)
    }

    @Test
    fun blankLoadCertificateByAliasDoesNotCancelActiveLoad() = runTest {
        val gate = CompletableDeferred<List<X509Certificate>?>()
        val viewModel = createViewModel(
            keyChainLoader = { gate.await() },
            parseChain = { _, alias -> listOf(fakeCert(alias = alias)) },
        )

        viewModel.loadCertificateByAlias("active")
        advanceUntilIdle()
        assertEquals(CertViewState.Loading, viewModel.state.value)

        viewModel.loadCertificateByAlias("   ")
        advanceUntilIdle()
        assertEquals(CertViewState.Loading, viewModel.state.value)

        gate.complete(listOf(stubX509()))
        advanceUntilIdle()
        assertEquals("active", (viewModel.state.value as CertViewState.Success).selectedCert.alias)
    }

    @Test
    fun openCaSheetLoadsOnIdleOrErrorAndReusesLoadedCatalog() = runTest {
        var calls = 0
        val fakeRepo = object : TrustedCaRepository {
            override suspend fun loadCatalog(): InstalledCaCatalog {
                calls++
                if (calls == 1) throw IllegalStateException("store unavailable")
                return InstalledCaCatalog(
                    userAndMdmCas = listOf(fakeCaSummary("user:1")),
                    systemCas = emptyList(),
                )
            }

            override suspend fun loadFullCertificate(alias: String): ParsedCertificate? = null
        }

        val viewModel = createViewModel(caRepository = fakeRepo)

        // Idle -> Error
        viewModel.openCaSheet()
        advanceUntilIdle()
        assertEquals(1, calls)
        assertTrue(viewModel.caSheetState.value is CaSheetState.Error)

        // Error -> Loaded on reopen
        viewModel.closeCaSheet()
        viewModel.openCaSheet()
        advanceUntilIdle()
        assertEquals(2, calls)
        assertTrue(viewModel.caSheetState.value is CaSheetState.Loaded)

        // Already Loaded -> does not re-fetch on reopen
        viewModel.closeCaSheet()
        viewModel.openCaSheet()
        advanceUntilIdle()
        assertEquals(2, calls)
    }

    @Test
    fun refreshProfileStateUpdatesFlow() = runTest {
        var restricted = false
        val viewModel = createViewModel(
            profileStateProvider = { EnterpriseProfileState(disallowConfigCredentials = restricted) },
        )
        assertFalse(viewModel.profileState.value.disallowConfigCredentials)

        restricted = true
        viewModel.refreshProfileState()
        assertTrue(viewModel.profileState.value.disallowConfigCredentials)
    }

    @Test
    fun loadKeyChainCertificateHandlesInterruptedAndParseErrors() = runTest {
        val viewModel = createViewModel(
            keyChainLoader = { alias ->
                when (alias) {
                    "good" -> listOf(stubX509())
                    "interrupt" -> throw InterruptedException("stopped")
                    else -> listOf(stubX509())
                }
            },
            parseChain = { _, alias ->
                if (alias == "bad-parse") throw IllegalArgumentException("bad DER")
                listOf(fakeCert(alias = alias))
            },
        )

        // InterruptedException with no previous success -> Error.
        viewModel.loadCertificateByAlias("interrupt")
        advanceUntilIdle()
        assertTrue(Thread.interrupted()) // clear flag left by handler
        assertEquals("interrupted", (viewModel.state.value as CertViewState.Error).message)

        // Load a valid cert, then interrupt -> restores previous success.
        viewModel.loadCertificateByAlias("good")
        advanceUntilIdle()
        val goodSuccess = viewModel.state.value as CertViewState.Success

        viewModel.loadCertificateByAlias("interrupt")
        advanceUntilIdle()
        assertTrue(Thread.interrupted()) // clear flag left by handler
        assertEquals(goodSuccess, viewModel.state.value)

        // Parse exception -> Error carrying previousSuccess.
        viewModel.loadCertificateByAlias("bad-parse")
        advanceUntilIdle()
        val parseErr = viewModel.state.value as CertViewState.Error
        assertEquals("parse-cert:bad DER", parseErr.message)
        assertEquals(goodSuccess, parseErr.previousSuccess)
    }

    private fun createViewModel(
        caRepository: TrustedCaRepository = object : TrustedCaRepository {
            override suspend fun loadCatalog(): InstalledCaCatalog =
                InstalledCaCatalog(emptyList(), emptyList())

            override suspend fun loadFullCertificate(alias: String): ParsedCertificate? = null
        },
        keyChainLoader: suspend (String) -> List<X509Certificate>? = { null },
        parseChain: suspend (List<X509Certificate>, String) -> List<ParsedCertificate> = { _, _ -> emptyList() },
        profileStateProvider: () -> EnterpriseProfileState = { EnterpriseProfileState() },
    ): CertViewModel = CertViewModel(
        caRepository = caRepository,
        keyChainLoader = keyChainLoader,
        parseChain = parseChain,
        profileStateProvider = profileStateProvider,
        stringProvider = { resId, args ->
            when (resId) {
                R.string.err_no_chain_for_alias -> "no-chain"
                R.string.err_access_denied_alias -> "access-denied"
                R.string.err_ca_unavailable -> "ca-unavailable"
                R.string.err_parse_ca -> "parse-ca:${args.firstOrNull()}"
                R.string.err_parse_cert -> "parse-cert:${args.firstOrNull()}"
                R.string.err_loading_interrupted -> "interrupted"
                R.string.msg_no_cert_selected_disallow -> "disallow"
                else -> "res-$resId"
            }
        },
    )

    private fun fakeCert(
        alias: String,
        source: CertificateSource = CertificateSource.KEYCHAIN,
    ): ParsedCertificate = ParsedCertificate(
        version = 3,
        primaryName = alias,
        subject = "CN=$alias",
        subjectAttributes = emptyList(),
        issuer = "CN=Issuer",
        issuerAttributes = emptyList(),
        serialNumberHex = "01",
        serialNumberDecimal = "1",
        subjectAlternativeNames = emptyList(),
        issuerAlternativeNames = emptyList(),
        notBefore = Instant.parse("2026-01-01T00:00:00Z"),
        notAfter = Instant.parse("2027-01-01T00:00:00Z"),
        validityStatus = ValidityStatus.VALID,
        daysUntilExpiry = 100,
        daysUntilValid = 0,
        publicKeyAlgorithm = "EC",
        publicKeyCurveOrDetail = "secp256r1 (P-256)",
        publicKeySize = 256,
        signatureAlgorithm = "SHA256withECDSA",
        sha256Fingerprint = "AA:$alias",
        sha1Fingerprint = "BB:$alias",
        subjectKeyIdentifier = null,
        authorityKeyIdentifier = null,
        isSelfIssued = true,
        isSelfSigned = true,
        chainIndex = 0,
        chainLength = 1,
        chainRole = ChainRole.SINGLE,
        source = source,
        alias = alias,
        standardExtensions = emptyList(),
        allExtensions = emptyList(),
        rawPem = null,
        rawDerHex = "",
    )

    private fun fakeCaSummary(alias: String): TrustedCaSummary = TrustedCaSummary(
        alias = alias,
        category = CaCategory.USER_OR_MDM,
        commonName = alias,
        organization = null,
        issuerName = alias,
        notAfter = Instant.parse("2027-01-01T00:00:00Z"),
        validityStatus = ValidityStatus.VALID,
        sha256Short = "AA:BB",
    )

    private fun stubX509(): X509Certificate = SHARED_CERT

    companion object {
        private val SHARED_CERT: X509Certificate by lazy {
            val kp = java.security.KeyPairGenerator.getInstance("EC").apply {
                initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
            }.generateKeyPair()
            val sigAlgId = org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                org.bouncycastle.asn1.ASN1ObjectIdentifier("1.2.840.10045.4.3.2"),
            )
            val dn = org.bouncycastle.asn1.x500.X500Name("CN=test.example")
            val tbs = org.bouncycastle.asn1.x509.V3TBSCertificateGenerator().apply {
                setSerialNumber(org.bouncycastle.asn1.ASN1Integer(java.math.BigInteger.ONE))
                setSignature(sigAlgId)
                setIssuer(dn)
                setStartDate(org.bouncycastle.asn1.x509.Time(java.util.Date.from(Instant.parse("2026-01-01T00:00:00Z"))))
                setEndDate(org.bouncycastle.asn1.x509.Time(java.util.Date.from(Instant.parse("2027-01-01T00:00:00Z"))))
                setSubject(dn)
                setSubjectPublicKeyInfo(org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(kp.public.encoded))
            }.generateTBSCertificate()
            val sig = java.security.Signature.getInstance("SHA256withECDSA").apply {
                initSign(kp.private)
                update(tbs.encoded)
            }.sign()
            val der = org.bouncycastle.asn1.DERSequence(
                org.bouncycastle.asn1.ASN1EncodableVector().apply {
                    add(tbs)
                    add(sigAlgId)
                    add(org.bouncycastle.asn1.DERBitString(sig))
                },
            ).encoded
            java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(java.io.ByteArrayInputStream(der)) as X509Certificate
        }
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class MainDispatcherRule(
    val dispatcher: TestDispatcher = StandardTestDispatcher(),
) : TestWatcher() {
    override fun starting(description: Description) {
        Dispatchers.setMain(dispatcher)
    }

    override fun finished(description: Description) {
        Dispatchers.resetMain()
    }
}
