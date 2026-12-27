package io.github.mobilutils.cert_eku_oid_viewer.data

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.RestrictionsManager
import android.content.pm.CrossProfileApps
import android.os.Build
import android.os.UserHandle
import android.os.UserManager
import io.github.mobilutils.cert_eku_oid_viewer.ui.MainActivity

/**
 * Detected Android Enterprise enrollment / container context for the running process.
 */
enum class ProfileMode {
    UNENROLLED,
    PERSONAL_WITH_WORK_PROFILE,
    WORK_PROFILE_CONTAINER,
    DEVICE_OWNER_MANAGED,
}

/**
 * Another profile (e.g., COPE Work Profile or Personal Profile) where this app is also installed
 * and launchable in 1 tap via [CrossProfileApps] (Android 9 / API 28+).
 */
data class SwitchableProfile(
    val userHandle: UserHandle,
    val label: String,
)

/**
 * Optional EMM / MDM Managed App Configuration values pushed via [RestrictionsManager].
 */
data class ManagedAppConfig(
    val preconfiguredAliases: List<String> = emptyList(),
    val defaultHost: String? = null,
    val defaultPort: Int = -1,
)

/**
 * Snapshot of current device profile, container isolation, and MDM restrictions.
 */
data class EnterpriseProfileState(
    val mode: ProfileMode = ProfileMode.UNENROLLED,
    val hasWorkProfileSibling: Boolean = false,
    val disallowConfigCredentials: Boolean = false,
    val switchableProfiles: List<SwitchableProfile> = emptyList(),
    val managedConfig: ManagedAppConfig = ManagedAppConfig(),
)

/**
 * Android 9 (API 28+) compatible enterprise container & profile helper.
 *
 * Detects Personal vs Work Profile (COPE/BYOD) vs Fully Managed (COBO) environments,
 * reads EMM Managed Configurations, and supports 1-tap profile switching via [CrossProfileApps].
 */
object EnterpriseProfileManager {

    private const val KEY_PRECONFIGURED_ALIASES = "preconfigured_aliases"
    private const val KEY_DEFAULT_HOST = "default_host"
    private const val KEY_DEFAULT_PORT = "default_port"

    fun detectState(context: Context): EnterpriseProfileState {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        val userManager = context.getSystemService(UserManager::class.java)
        val crossProfileApps = context.getSystemService(CrossProfileApps::class.java)

        val activeAdminPackages = runCatching {
            dpm?.activeAdmins?.map { it.packageName }.orEmpty()
        }.getOrElse { emptyList() }

        val isDeviceOwner = runCatching {
            dpm != null && activeAdminPackages.any { dpm.isDeviceOwnerApp(it) }
        }.getOrDefault(false)

        val hasProfileOwner = runCatching {
            dpm != null && activeAdminPackages.any { dpm.isProfileOwnerApp(it) }
        }.getOrDefault(false)

        // UserManager.isManagedProfile is public from API 30 (Android 11); on Android 9-10
        // (API 28-29) we rely on DevicePolicyManager.isProfileOwnerApp().
        val isManagedProfile = isManagedProfileCompat(
            sdkInt = Build.VERSION.SDK_INT,
            hasProfileOwner = hasProfileOwner,
            isManagedProfileFromSystem = {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    userManager?.isManagedProfile == true
                } else {
                    hasProfileOwner
                }
            },
        )

        val hasSiblingProfiles = runCatching {
            (userManager?.userProfiles?.size ?: 1) > 1
        }.getOrDefault(false)

        val disallowConfigCredentials = runCatching {
            userManager?.hasUserRestriction(UserManager.DISALLOW_CONFIG_CREDENTIALS) == true
        }.getOrDefault(false)

        val switchableProfiles = runCatching {
            crossProfileApps?.targetUserProfiles.orEmpty().map { userHandle ->
                val label = runCatching {
                    crossProfileApps?.getProfileSwitchingLabel(userHandle)?.toString()
                }.getOrNull().orEmpty()
                SwitchableProfile(userHandle = userHandle, label = label)
            }
        }.getOrElse { emptyList() }

        val mode = resolveProfileMode(
            isManagedProfile = isManagedProfile,
            isDeviceOwner = isDeviceOwner,
            hasSiblingProfiles = hasSiblingProfiles,
            hasSwitchableProfiles = switchableProfiles.isNotEmpty(),
        )

        val managedConfig = readManagedConfig(context)

        return EnterpriseProfileState(
            mode = mode,
            hasWorkProfileSibling = hasSiblingProfiles || switchableProfiles.isNotEmpty(),
            disallowConfigCredentials = disallowConfigCredentials,
            switchableProfiles = switchableProfiles,
            managedConfig = managedConfig,
        )
    }

    fun readManagedConfig(context: Context): ManagedAppConfig {
        val restrictionsManager = context.getSystemService(RestrictionsManager::class.java)
            ?: return ManagedAppConfig()

        return runCatching {
            val bundle = restrictionsManager.applicationRestrictions ?: return ManagedAppConfig()
            parseManagedConfig(
                rawAliases = bundle.getString(KEY_PRECONFIGURED_ALIASES),
                rawHost = bundle.getString(KEY_DEFAULT_HOST),
                rawPort = bundle.getInt(KEY_DEFAULT_PORT, -1),
            )
        }.getOrElse { ManagedAppConfig() }
    }

    internal fun isManagedProfileCompat(
        sdkInt: Int,
        hasProfileOwner: Boolean,
        isManagedProfileFromSystem: () -> Boolean,
    ): Boolean = if (sdkInt >= Build.VERSION_CODES.R) {
        runCatching { isManagedProfileFromSystem() }.getOrDefault(hasProfileOwner)
    } else {
        hasProfileOwner
    }

    internal fun resolveProfileMode(
        isManagedProfile: Boolean,
        isDeviceOwner: Boolean,
        hasSiblingProfiles: Boolean,
        hasSwitchableProfiles: Boolean,
    ): ProfileMode = when {
        isManagedProfile -> ProfileMode.WORK_PROFILE_CONTAINER
        isDeviceOwner -> ProfileMode.DEVICE_OWNER_MANAGED
        hasSiblingProfiles || hasSwitchableProfiles -> ProfileMode.PERSONAL_WITH_WORK_PROFILE
        else -> ProfileMode.UNENROLLED
    }

    internal fun parseManagedConfig(
        rawAliases: String?,
        rawHost: String?,
        rawPort: Int,
    ): ManagedAppConfig {
        val aliases = rawAliases.orEmpty()
            .split(',', ';', '\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()

        val host = rawHost?.trim()?.takeIf { it.isNotEmpty() }

        return ManagedAppConfig(
            preconfiguredAliases = aliases,
            defaultHost = host,
            defaultPort = if (rawPort in 1..65535) rawPort else -1,
        )
    }

    /**
     * Launch this app's [MainActivity] inside [targetUserHandle] via [CrossProfileApps] (API 28+).
     */
    fun switchToProfile(context: Context, targetUserHandle: UserHandle): Boolean {
        val crossProfileApps = context.getSystemService(CrossProfileApps::class.java) ?: return false
        return runCatching {
            val component = ComponentName(context, MainActivity::class.java)
            crossProfileApps.startMainActivity(component, targetUserHandle)
            true
        }.getOrDefault(false)
    }
}
