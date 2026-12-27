package io.github.mobilutils.cert_eku_oid_viewer.data

import io.github.mobilutils.cert_eku_oid_viewer.model.CertificateSource
import io.github.mobilutils.cert_eku_oid_viewer.model.ParsedCertificate
import io.github.mobilutils.cert_eku_oid_viewer.model.ValidityStatus
import io.github.mobilutils.cert_eku_oid_viewer.parser.CertParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.time.Instant

/**
 * Category of a CA certificate installed inside Android's `AndroidCAStore` for the active profile.
 */
enum class CaCategory {
    USER_OR_MDM,
    SYSTEM,
}

/**
 * Lightweight summary for listing CAs in the Trusted CAs sheet without paying full ASN.1 cost
 * for ~150 system roots up front.
 */
data class TrustedCaSummary(
    val alias: String,
    val category: CaCategory,
    val commonName: String,
    val organization: String?,
    val issuerName: String,
    val notAfter: Instant,
    val validityStatus: ValidityStatus,
    val sha256Short: String,
)

/**
 * Partitioned catalog of installed User/MDM and System Trusted CA certificates.
 */
data class InstalledCaCatalog(
    val userAndMdmCas: List<TrustedCaSummary>,
    val systemCas: List<TrustedCaSummary>,
)

/**
 * Data source abstraction for reading installed Trusted CA certificates from `AndroidCAStore`.
 */
interface TrustedCaRepository {
    suspend fun loadCatalog(): InstalledCaCatalog
    suspend fun loadFullCertificate(alias: String): ParsedCertificate?
}

/**
 * Reads installed CA certificates from Android's `AndroidCAStore` for the active user/work profile.
 *
 * Works offline on Android 9+ (API 28+) across unenrolled phones, COPE/BYOD Work Profiles, and
 * Fully Managed (COBO) devices.
 */
class InstalledCaRepository : TrustedCaRepository {

    companion object {
        private const val ANDROID_CA_STORE = "AndroidCAStore"
        private const val USER_ALIAS_PREFIX = "user:"
    }

    /**
     * Load lightweight summaries of all User/MDM and System CAs in the active profile.
     * Prioritizes `user:*` entries and isolates per-alias read errors for OEM ROM resilience.
     */
    override suspend fun loadCatalog(): InstalledCaCatalog = withContext(Dispatchers.IO) {
        val keyStore = KeyStore.getInstance(ANDROID_CA_STORE).apply { load(null, null) }
        val aliases = keyStore.aliases().toList()
        val now = Instant.now()

        val (userAliases, systemAliases) = aliases.partition { it.startsWith(USER_ALIAS_PREFIX) }

        val userCas = userAliases
            .mapNotNull { alias -> readSummary(keyStore, alias, CaCategory.USER_OR_MDM, now) }
            .sortedBy { it.commonName.lowercase() }

        val systemCas = systemAliases
            .mapNotNull { alias -> readSummary(keyStore, alias, CaCategory.SYSTEM, now) }
            .sortedBy { it.commonName.lowercase() }

        InstalledCaCatalog(
            userAndMdmCas = userCas,
            systemCas = systemCas,
        )
    }

    /**
     * Load and fully parse a single CA certificate by its `AndroidCAStore` alias.
     */
    override suspend fun loadFullCertificate(alias: String): ParsedCertificate? = withContext(Dispatchers.IO) {
        val keyStore = KeyStore.getInstance(ANDROID_CA_STORE).apply { load(null, null) }
        val cert = keyStore.getCertificate(alias) as? X509Certificate ?: return@withContext null
        val source = if (alias.startsWith(USER_ALIAS_PREFIX)) {
            CertificateSource.CA_USER_OR_MDM
        } else {
            CertificateSource.CA_SYSTEM
        }
        CertParser.parseCertificate(
            cert = cert,
            chainIndex = 0,
            chainLength = 1,
            source = source,
            alias = alias,
        )
    }

    private fun readSummary(
        keyStore: KeyStore,
        alias: String,
        category: CaCategory,
        now: Instant,
    ): TrustedCaSummary? {
        return runCatching {
            val cert = keyStore.getCertificate(alias) as? X509Certificate ?: return null
            val subjectX500 = runCatching { X500Name.getInstance(cert.subjectX500Principal.encoded) }.getOrNull()
            val issuerX500 = runCatching { X500Name.getInstance(cert.issuerX500Principal.encoded) }.getOrNull()

            val cn = subjectX500?.firstAttribute(BCStyle.CN)
            val org = subjectX500?.firstAttribute(BCStyle.O)
            val ou = subjectX500?.firstAttribute(BCStyle.OU)
            val displayName = cn ?: org ?: ou ?: cert.subjectX500Principal.name.ifBlank { alias }

            val issuerDisplay = issuerX500?.firstAttribute(BCStyle.CN)
                ?: issuerX500?.firstAttribute(BCStyle.O)
                ?: cert.issuerX500Principal.name

            val notBefore = cert.notBefore.toInstant()
            val notAfter = cert.notAfter.toInstant()
            val (status, _, _) = CertParser.evaluateValidity(notBefore, notAfter, now)

            val sha256Short = runCatching {
                MessageDigest.getInstance("SHA-256")
                    .digest(cert.encoded)
                    .take(8)
                    .joinToString(":") { "%02X".format(it) }
            }.getOrDefault("")

            TrustedCaSummary(
                alias = alias,
                category = category,
                commonName = displayName,
                organization = org?.takeIf { it != displayName },
                issuerName = issuerDisplay,
                notAfter = notAfter,
                validityStatus = status,
                sha256Short = sha256Short,
            )
        }.getOrNull()
    }

    private fun X500Name.firstAttribute(oid: org.bouncycastle.asn1.ASN1ObjectIdentifier): String? {
        val rdns = getRDNs(oid)
        if (rdns.isEmpty()) return null
        return rdns.first().first?.value?.toString()?.takeIf { it.isNotBlank() }
    }
}
