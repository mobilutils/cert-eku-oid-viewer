package io.github.mobilutils.certificate_viewer_ext_attr_oids.viewmodel

import android.app.Activity
import android.security.KeyChain
import android.security.KeyChainException
import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import io.github.mobilutils.certificate_viewer_ext_attr_oids.model.ParsedCertificate
import io.github.mobilutils.certificate_viewer_ext_attr_oids.parser.CertParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Sealed class representing the current state of the certificate viewer.
 */
sealed class CertViewState {
    object Idle : CertViewState()
    object Loading : CertViewState()
    data class Error(val message: String, val isUserCancellation: Boolean = false) : CertViewState()
    data class Success(val parsed: ParsedCertificate) : CertViewState()
}

/**
 * ViewModel that handles certificate selection via KeyChain and parsing.
 *
 * Flow:
 * 1. User triggers selection -> shows native KeyChain picker via Activity
 * 2. User picks alias -> loads cert chain on Dispatchers.IO
 * 3. Parses cert with CertParser -> emits Success state
 */
class CertViewModel(
    private val application: android.app.Application
) : ViewModel() {

    private val _state = MutableStateFlow<CertViewState>(CertViewState.Idle)
    val state: StateFlow<CertViewState> = _state.asStateFlow()

    private var currentCertChain: Array<X509Certificate>? = null

    /**
     * Factory for creating CertViewModel instances with Application context.
     */
    class Factory(private val application: android.app.Application) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return CertViewModel(application) as T
        }
    }

    /**
     * Launch the native KeyChain certificate picker.
     *
     * Uses KeyChain.choosePrivateKeyAlias() which shows the system's native
     * certificate selection UI. The result is delivered via callback.
     */
    fun selectCertificate(activity: Activity) {
        viewModelScope.launch {
            _state.value = CertViewState.Loading

              // KeyChain.choosePrivateKeyAlias() MUST be called on the main (UI) thread
              // because it displays a dialog. Load/parse happens on Dispatchers.IO.
            val alias = try {
                var result: String? = null
                val latch = CountDownLatch(1)

                KeyChain.choosePrivateKeyAlias(
                    activity,
                      { selectedAlias: String? ->
                        result = selectedAlias
                        latch.countDown()
                      },
                    null,                // keyTypes
                    null,                // issuers
                    null as String?,     // host
                      -1,                  // port
                    null                 // alias
                  )

                latch.await(30, TimeUnit.SECONDS)
                result
              } catch (e: KeyChainException) {
                Log.e(TAG, "KeyChain exception during selection", e)
                _state.value = CertViewState.Error(
                    message = "KeyChain error: ${e.message}",
                    isUserCancellation = false
                  )
                return@launch
              } catch (e: Exception) {
                Log.e(TAG, "Error during certificate selection", e)
                _state.value = CertViewState.Error(
                    message = "Selection failed: ${e.message}",
                    isUserCancellation = false
                  )
                return@launch
              }

            if (alias == null) {
                _state.value = CertViewState.Error(
                    message = "No certificate selected",
                    isUserCancellation = true
                  )
                return@launch
              }

            Log.d(TAG, "Selected alias: $alias")
            loadAndParseCertificate(alias)
          }
    }

    /**
     * Load the certificate chain for the given alias and parse it.
     */
    private fun loadAndParseCertificate(alias: String) {
        viewModelScope.launch {
            try {
                val chain = withContext(Dispatchers.IO) {
                    KeyChain.getCertificateChain(application, alias)
                }

                if (chain.isNullOrEmpty()) {
                    _state.value = CertViewState.Error(
                        message = "No certificate found for alias: $alias"
                    )
                    return@launch
                }

                // Store reference for cleanup in onCleared()
                currentCertChain = chain

                // Parse the certificate on IO thread
                val parsed = withContext(Dispatchers.IO) {
                    CertParser.parseCertificateChain(chain.toList())
                }

                _state.value = CertViewState.Success(parsed)

            } catch (e: KeyChainException) {
                Log.e(TAG, "KeyChain exception during cert load", e)
                _state.value = CertViewState.Error(
                    message = "Certificate load failed: ${e.message}",
                    isUserCancellation = false
                )
            } catch (e: InterruptedException) {
                Log.w(TAG, "Certificate loading was interrupted")
                Thread.currentThread().interrupt()
                _state.value = CertViewState.Error(
                    message = "Certificate loading was interrupted"
                )
            } catch (e: Exception) {
                Log.e(TAG, "Error parsing certificate", e)
                _state.value = CertViewState.Error(
                    message = "Parsing failed: ${e.message}"
                )
            }
        }
    }

    /**
     * Reset state to idle (used after error to re-trigger selection).
     */
    fun retry() {
        _state.value = CertViewState.Idle
    }

    /**
     * Clean up heavy objects when the ViewModel is cleared.
     */
    override fun onCleared() {
        super.onCleared()
        // Release certificate chain reference to allow GC
        currentCertChain = null
    }

    companion object {
        private const val TAG = "CertViewModel"
    }
}
