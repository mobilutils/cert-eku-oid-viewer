package io.github.mobilutils.cert_eku_oid_viewer.viewmodel

import android.app.Application
import android.security.KeyChain
import android.security.KeyChainException
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import io.github.mobilutils.cert_eku_oid_viewer.R
import io.github.mobilutils.cert_eku_oid_viewer.data.EnterpriseProfileManager
import io.github.mobilutils.cert_eku_oid_viewer.data.EnterpriseProfileState
import io.github.mobilutils.cert_eku_oid_viewer.data.InstalledCaCatalog
import io.github.mobilutils.cert_eku_oid_viewer.data.InstalledCaRepository
import io.github.mobilutils.cert_eku_oid_viewer.data.TrustedCaRepository
import io.github.mobilutils.cert_eku_oid_viewer.model.CertificateSource
import io.github.mobilutils.cert_eku_oid_viewer.model.ParsedCertificate
import io.github.mobilutils.cert_eku_oid_viewer.parser.CertParser
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicReference

/**
 * Primary screen state for certificate inspection.
 */
sealed class CertViewState {
    data object Idle : CertViewState()
    data object Loading : CertViewState()
    data class Error(
        val message: String,
        val previousSuccess: Success? = null,
    ) : CertViewState()
    data class Success(
        val chain: List<ParsedCertificate>,
        val selectedIndex: Int = 0,
    ) : CertViewState() {
        val selectedCert: ParsedCertificate
            get() = chain[selectedIndex.coerceIn(chain.indices)]
    }
}

/**
 * State for the Installed Trusted CAs bottom sheet (`AndroidCAStore`).
 */
sealed class CaSheetState {
    data object Idle : CaSheetState()
    data object Loading : CaSheetState()
    data class Loaded(val catalog: InstalledCaCatalog) : CaSheetState()
    data class Error(val message: String) : CaSheetState()
}

/**
 * ViewModel for offline X.509 certificate inspection across KeyChain credentials and AndroidCAStore.
 *
 * Architecture notes:
 * - Holds no Activity reference; the UI triggers `KeyChain.choosePrivateKeyAlias` and delivers
 *   the selected alias via [onKeyChainAliasResult] without blocking the main thread.
 * - Cancels any prior in-flight certificate or CA catalog load before starting a new one so stale
 *   responses can never overwrite newer selections.
 * - Cancelling the KeyChain picker never strands the user on an error screen and preserves any
 *   already-loaded certificate; errors retain [CertViewState.Error.previousSuccess] for recovery.
 * - Supports direct alias fetching (for silently MDM-granted credentials via `grantKeyPairToApp`
 *   or Managed App Configurations) and full multi-certificate chain navigation.
 */
class CertViewModel internal constructor(
    private val caRepository: TrustedCaRepository,
    private val keyChainLoader: suspend (String) -> List<X509Certificate>?,
    private val parseChain: suspend (List<X509Certificate>, String) -> List<ParsedCertificate>,
    private val profileStateProvider: () -> EnterpriseProfileState,
    private val stringProvider: (resId: Int, formatArgs: Array<out Any>) -> String,
) : ViewModel() {

    constructor(
        application: Application,
        caRepository: TrustedCaRepository = InstalledCaRepository(),
    ) : this(
        caRepository = caRepository,
        keyChainLoader = { alias ->
            withContext(Dispatchers.IO) {
                KeyChain.getCertificateChain(application, alias)?.toList()
            }
        },
        parseChain = { chain, alias ->
            withContext(Dispatchers.IO) {
                CertParser.parseCertificateChain(
                    chain = chain,
                    source = CertificateSource.KEYCHAIN,
                    alias = alias,
                )
            }
        },
        profileStateProvider = { EnterpriseProfileManager.detectState(application) },
        stringProvider = { resId, args ->
            if (args.isEmpty()) application.getString(resId)
            else application.getString(resId, *args)
        },
    )

    private val _state = MutableStateFlow<CertViewState>(CertViewState.Idle)
    val state: StateFlow<CertViewState> = _state.asStateFlow()

    private val _profileState = MutableStateFlow(profileStateProvider())
    val profileState: StateFlow<EnterpriseProfileState> = _profileState.asStateFlow()

    private val _caSheetVisible = MutableStateFlow(false)
    val caSheetVisible: StateFlow<Boolean> = _caSheetVisible.asStateFlow()

    private val _caSheetState = MutableStateFlow<CaSheetState>(CaSheetState.Idle)
    val caSheetState: StateFlow<CaSheetState> = _caSheetState.asStateFlow()

    private val _infoMessage = MutableStateFlow<String?>(null)
    val infoMessage: StateFlow<String?> = _infoMessage.asStateFlow()

    private val certLoadJobRef = AtomicReference<Job?>(null)
    private val caCatalogJobRef = AtomicReference<Job?>(null)

    // Preserved across rapid load replacements on the main thread so cancelling a Loading state
    // does not lose the last displayed certificate for error recovery.
    private var lastKnownSuccess: CertViewState.Success? = null

    class Factory(private val application: Application) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return CertViewModel(application) as T
        }
    }

    /**
     * Refresh enterprise profile state, CrossProfileApps targets, and MDM Managed Configurations.
     */
    fun refreshProfileState() {
        _profileState.value = profileStateProvider()
    }

    /**
     * Callback invoked by the UI when `KeyChain.choosePrivateKeyAlias` finishes.
     * May be called from a Binder thread; safely dispatches onto [viewModelScope].
     */
    fun onKeyChainAliasResult(alias: String?) {
        replaceCertLoadJob {
            if (alias.isNullOrBlank()) {
                // Preserve any currently displayed certificate; avoid dead-end cancellation error screens.
                when (_state.value) {
                    is CertViewState.Success -> Unit
                    is CertViewState.Loading -> {
                        _state.value = lastKnownSuccess ?: CertViewState.Idle
                    }
                    else -> {
                        lastKnownSuccess = null
                        _state.value = CertViewState.Idle
                    }
                }
                if (_profileState.value.disallowConfigCredentials) {
                    _infoMessage.value = getString(R.string.msg_no_cert_selected_disallow)
                }
                return@replaceCertLoadJob
            }

            loadKeyChainCertificate(alias)
        }
    }

    /**
     * Directly fetch a KeyChain certificate chain by alias name (useful for silently MDM-granted
     * certificates via `DevicePolicyManager.grantKeyPairToApp` or Managed Config shortcuts).
     */
    fun loadCertificateByAlias(alias: String) {
        val trimmed = alias.trim()
        if (trimmed.isEmpty()) return
        replaceCertLoadJob {
            loadKeyChainCertificate(trimmed)
        }
    }

    private suspend fun loadKeyChainCertificate(alias: String) {
        val previousSuccess = capturePreviousSuccess()
        lastKnownSuccess = previousSuccess
        _state.value = CertViewState.Loading

        try {
            val chain = keyChainLoader(alias)
            currentCoroutineContext().ensureActive()

            if (chain.isNullOrEmpty()) {
                _state.value = CertViewState.Error(
                    message = getString(R.string.err_no_chain_for_alias),
                    previousSuccess = previousSuccess,
                )
                return
            }

            val parsedChain = parseChain(chain, alias)
            currentCoroutineContext().ensureActive()

            val success = CertViewState.Success(chain = parsedChain, selectedIndex = 0)
            lastKnownSuccess = success
            _state.value = success
        } catch (e: CancellationException) {
            throw e
        } catch (e: KeyChainException) {
            currentCoroutineContext().ensureActive()
            _state.value = CertViewState.Error(
                message = getString(
                    R.string.err_keychain_access,
                    e.message ?: getString(R.string.err_keychain_unreadable),
                ),
                previousSuccess = previousSuccess,
            )
        } catch (e: SecurityException) {
            currentCoroutineContext().ensureActive()
            _state.value = CertViewState.Error(
                message = getString(R.string.err_access_denied_alias),
                previousSuccess = previousSuccess,
            )
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            currentCoroutineContext().ensureActive()
            _state.value = previousSuccess ?: CertViewState.Error(
                message = getString(R.string.err_loading_interrupted),
            )
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            _state.value = CertViewState.Error(
                message = getString(R.string.err_parse_cert, e.message ?: e.javaClass.simpleName),
                previousSuccess = previousSuccess,
            )
        }
    }

    /**
     * Switch the active certificate inside a multi-certificate chain (Leaf -> Intermediate -> Root).
     */
    fun selectChainIndex(index: Int) {
        val current = _state.value as? CertViewState.Success ?: return
        if (index in current.chain.indices && index != current.selectedIndex) {
            val updated = current.copy(selectedIndex = index)
            lastKnownSuccess = updated
            _state.value = updated
        }
    }

    /**
     * Restore the previously displayed certificate after a failed load.
     */
    fun restorePreviousSuccess() {
        val previous = (_state.value as? CertViewState.Error)?.previousSuccess ?: return
        lastKnownSuccess = previous
        _state.value = previous
    }

    /**
     * Open the Installed Trusted CAs bottom sheet and load `AndroidCAStore` if needed.
     */
    fun openCaSheet() {
        _caSheetVisible.value = true
        if (_caSheetState.value is CaSheetState.Idle || _caSheetState.value is CaSheetState.Error) {
            refreshInstalledCas()
        }
    }

    fun closeCaSheet() {
        _caSheetVisible.value = false
        caCatalogJobRef.getAndSet(null)?.cancel()
        if (_caSheetState.value is CaSheetState.Loading) {
            _caSheetState.value = CaSheetState.Idle
        }
    }

    fun refreshInstalledCas() {
        replaceCaCatalogJob {
            _caSheetState.value = CaSheetState.Loading
            try {
                val catalog = caRepository.loadCatalog()
                currentCoroutineContext().ensureActive()
                _caSheetState.value = CaSheetState.Loaded(catalog)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                _caSheetState.value = CaSheetState.Error(
                    message = e.message ?: e.javaClass.simpleName,
                )
            }
        }
    }

    /**
     * Inspect a selected Trusted CA certificate from `AndroidCAStore`.
     */
    fun selectTrustedCa(alias: String) {
        closeCaSheet()
        replaceCertLoadJob {
            val previousSuccess = capturePreviousSuccess()
            lastKnownSuccess = previousSuccess
            _state.value = CertViewState.Loading
            try {
                val parsed = caRepository.loadFullCertificate(alias)
                currentCoroutineContext().ensureActive()
                if (parsed == null) {
                    _state.value = CertViewState.Error(
                        message = getString(R.string.err_ca_unavailable),
                        previousSuccess = previousSuccess,
                    )
                } else {
                    val success = CertViewState.Success(chain = listOf(parsed), selectedIndex = 0)
                    lastKnownSuccess = success
                    _state.value = success
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                _state.value = CertViewState.Error(
                    message = getString(R.string.err_parse_ca, e.message ?: e.javaClass.simpleName),
                    previousSuccess = previousSuccess,
                )
            }
        }
    }

    fun clearToHome() {
        certLoadJobRef.getAndSet(null)?.cancel()
        lastKnownSuccess = null
        _state.value = CertViewState.Idle
    }

    fun dismissInfoMessage() {
        _infoMessage.value = null
    }

    private fun capturePreviousSuccess(): CertViewState.Success? = when (val current = _state.value) {
        is CertViewState.Success -> current
        is CertViewState.Error -> current.previousSuccess
        else -> lastKnownSuccess
    }

    private fun replaceCertLoadJob(block: suspend () -> Unit) {
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) { block() }
        certLoadJobRef.getAndSet(newJob)?.cancel()
        newJob.start()
    }

    private fun replaceCaCatalogJob(block: suspend () -> Unit) {
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) { block() }
        caCatalogJobRef.getAndSet(newJob)?.cancel()
        newJob.start()
    }

    private fun getString(resId: Int, vararg args: Any): String = stringProvider(resId, args)
}
