package io.github.mobilutils.certificate_viewer_ext_attr_oids.viewmodel

import android.app.Application
import android.security.KeyChain
import android.security.KeyChainException
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import io.github.mobilutils.certificate_viewer_ext_attr_oids.data.EnterpriseProfileManager
import io.github.mobilutils.certificate_viewer_ext_attr_oids.data.EnterpriseProfileState
import io.github.mobilutils.certificate_viewer_ext_attr_oids.data.InstalledCaCatalog
import io.github.mobilutils.certificate_viewer_ext_attr_oids.data.InstalledCaRepository
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.CertificateSource
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.ParsedCertificate
import io.github.mobilutils.certificate_viewer_ext_attr_oids.parser.CertParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Primary screen state for certificate inspection.
 */
sealed class CertViewState {
    data object Idle : CertViewState()
    data object Loading : CertViewState()
    data class Error(val message: String) : CertViewState()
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
 * - Cancelling the KeyChain picker never strands the user on an error screen and preserves any
 *   already-loaded certificate.
 * - Supports direct alias fetching (for silently MDM-granted credentials via `grantKeyPairToApp`
 *   or Managed App Configurations) and full multi-certificate chain navigation.
 */
class CertViewModel(
    private val application: Application,
    private val caRepository: InstalledCaRepository = InstalledCaRepository(),
) : ViewModel() {

    private val _state = MutableStateFlow<CertViewState>(CertViewState.Idle)
    val state: StateFlow<CertViewState> = _state.asStateFlow()

    private val _profileState = MutableStateFlow(EnterpriseProfileManager.detectState(application))
    val profileState: StateFlow<EnterpriseProfileState> = _profileState.asStateFlow()

    private val _caSheetVisible = MutableStateFlow(false)
    val caSheetVisible: StateFlow<Boolean> = _caSheetVisible.asStateFlow()

    private val _caSheetState = MutableStateFlow<CaSheetState>(CaSheetState.Idle)
    val caSheetState: StateFlow<CaSheetState> = _caSheetState.asStateFlow()

    private val _infoMessage = MutableStateFlow<String?>(null)
    val infoMessage: StateFlow<String?> = _infoMessage.asStateFlow()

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
        _profileState.value = EnterpriseProfileManager.detectState(application)
    }

    /**
     * Callback invoked by the UI when `KeyChain.choosePrivateKeyAlias` finishes.
     * May be called from a Binder thread; safely dispatches onto [viewModelScope].
     */
    fun onKeyChainAliasResult(alias: String?) {
        viewModelScope.launch {
            if (alias.isNullOrBlank()) {
                // Preserve any currently displayed certificate; avoid dead-end cancellation error screens.
                if (_state.value !is CertViewState.Success) {
                    _state.value = CertViewState.Idle
                }
                if (_profileState.value.disallowConfigCredentials) {
                    _infoMessage.value =
                        "No certificate selected. Note: MDM policy DISALLOW_CONFIG_CREDENTIALS is active in this profile."
                }
                return@launch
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
        viewModelScope.launch {
            loadKeyChainCertificate(trimmed)
        }
    }

    private suspend fun loadKeyChainCertificate(alias: String) {
        val previousSuccess = _state.value as? CertViewState.Success
        _state.value = CertViewState.Loading

        try {
            val chain = withContext(Dispatchers.IO) {
                KeyChain.getCertificateChain(application, alias)
            }

            if (chain.isNullOrEmpty()) {
                _state.value = CertViewState.Error(
                    message = "No accessible certificate chain was found for this alias in the active profile. " +
                        "If it has not been granted to this app yet, use the system KeyChain picker."
                )
                return
            }

            val parsedChain = withContext(Dispatchers.IO) {
                CertParser.parseCertificateChain(
                    chain = chain.toList(),
                    source = CertificateSource.KEYCHAIN,
                    alias = alias,
                )
            }

            _state.value = CertViewState.Success(chain = parsedChain, selectedIndex = 0)
        } catch (e: KeyChainException) {
            _state.value = CertViewState.Error(
                message = "KeyChain access error: ${e.message ?: "Unable to read credential"}",
            )
        } catch (e: SecurityException) {
            _state.value = CertViewState.Error(
                message = "Access denied for this certificate alias in the current profile.",
            )
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            _state.value = previousSuccess ?: CertViewState.Error(
                message = "Certificate loading was interrupted.",
            )
        } catch (e: Exception) {
            _state.value = CertViewState.Error(
                message = "Failed to parse certificate: ${e.message ?: e.javaClass.simpleName}",
            )
        }
    }

    /**
     * Switch the active certificate inside a multi-certificate chain (Leaf -> Intermediate -> Root).
     */
    fun selectChainIndex(index: Int) {
        val current = _state.value as? CertViewState.Success ?: return
        if (index in current.chain.indices && index != current.selectedIndex) {
            _state.value = current.copy(selectedIndex = index)
        }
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
    }

    fun refreshInstalledCas() {
        viewModelScope.launch {
            _caSheetState.value = CaSheetState.Loading
            try {
                val catalog = caRepository.loadCatalog()
                _caSheetState.value = CaSheetState.Loaded(catalog)
            } catch (e: Exception) {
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
        _caSheetVisible.value = false
        viewModelScope.launch {
            _state.value = CertViewState.Loading
            try {
                val parsed = caRepository.loadFullCertificate(alias)
                if (parsed == null) {
                    _state.value = CertViewState.Error(
                        message = "Selected CA certificate is no longer available in AndroidCAStore.",
                    )
                } else {
                    _state.value = CertViewState.Success(chain = listOf(parsed), selectedIndex = 0)
                }
            } catch (e: Exception) {
                _state.value = CertViewState.Error(
                    message = "Failed to parse CA certificate: ${e.message ?: e.javaClass.simpleName}",
                )
            }
        }
    }

    fun clearToHome() {
        _state.value = CertViewState.Idle
    }

    fun dismissInfoMessage() {
        _infoMessage.value = null
    }
}
