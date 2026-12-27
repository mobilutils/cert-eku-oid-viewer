package io.github.mobilutils.cert_eku_oid_viewer.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EnterpriseProfileManagerTest {

    @Test
    fun isManagedProfileCompatHandlesApi28And29VersusApi30Plus() {
        var systemCalled = false

        // API 28 & 29 rely on hasProfileOwner without calling UserManager.isManagedProfile.
        assertTrue(
            EnterpriseProfileManager.isManagedProfileCompat(
                sdkInt = 28,
                hasProfileOwner = true,
                isManagedProfileFromSystem = {
                    systemCalled = true
                    false
                },
            ),
        )
        assertFalse(systemCalled)

        assertFalse(
            EnterpriseProfileManager.isManagedProfileCompat(
                sdkInt = 29,
                hasProfileOwner = false,
                isManagedProfileFromSystem = {
                    systemCalled = true
                    true
                },
            ),
        )
        assertFalse(systemCalled)

        // API 30+ prefers system API result.
        assertTrue(
            EnterpriseProfileManager.isManagedProfileCompat(
                sdkInt = 30,
                hasProfileOwner = false,
                isManagedProfileFromSystem = {
                    systemCalled = true
                    true
                },
            ),
        )
        assertTrue(systemCalled)

        // API 30+ falls back to hasProfileOwner if system call throws.
        assertTrue(
            EnterpriseProfileManager.isManagedProfileCompat(
                sdkInt = 34,
                hasProfileOwner = true,
                isManagedProfileFromSystem = { throw SecurityException("denied") },
            ),
        )
        assertFalse(
            EnterpriseProfileManager.isManagedProfileCompat(
                sdkInt = 34,
                hasProfileOwner = false,
                isManagedProfileFromSystem = { throw SecurityException("denied") },
            ),
        )
    }

    @Test
    fun resolveProfileModePrioritizesManagedContainersCorrectly() {
        assertEquals(
            ProfileMode.WORK_PROFILE_CONTAINER,
            EnterpriseProfileManager.resolveProfileMode(
                isManagedProfile = true,
                isDeviceOwner = true,
                hasSiblingProfiles = true,
                hasSwitchableProfiles = true,
            ),
        )
        assertEquals(
            ProfileMode.DEVICE_OWNER_MANAGED,
            EnterpriseProfileManager.resolveProfileMode(
                isManagedProfile = false,
                isDeviceOwner = true,
                hasSiblingProfiles = true,
                hasSwitchableProfiles = true,
            ),
        )
        assertEquals(
            ProfileMode.PERSONAL_WITH_WORK_PROFILE,
            EnterpriseProfileManager.resolveProfileMode(
                isManagedProfile = false,
                isDeviceOwner = false,
                hasSiblingProfiles = true,
                hasSwitchableProfiles = false,
            ),
        )
        assertEquals(
            ProfileMode.PERSONAL_WITH_WORK_PROFILE,
            EnterpriseProfileManager.resolveProfileMode(
                isManagedProfile = false,
                isDeviceOwner = false,
                hasSiblingProfiles = false,
                hasSwitchableProfiles = true,
            ),
        )
        assertEquals(
            ProfileMode.UNENROLLED,
            EnterpriseProfileManager.resolveProfileMode(
                isManagedProfile = false,
                isDeviceOwner = false,
                hasSiblingProfiles = false,
                hasSwitchableProfiles = false,
            ),
        )
    }

    @Test
    fun parseManagedConfigSplitsDelimitersDeduplicatesAndValidatesPort() {
        val parsed = EnterpriseProfileManager.parseManagedConfig(
            rawAliases = "  vpn-cert, wifi-cert; ,  vpn-cert\n mdm-auth ; \n ",
            rawHost = "  radius.corp.example  ",
            rawPort = 443,
        )
        assertEquals(listOf("vpn-cert", "wifi-cert", "mdm-auth"), parsed.preconfiguredAliases)
        assertEquals("radius.corp.example", parsed.defaultHost)
        assertEquals(443, parsed.defaultPort)

        val boundaries = listOf(-1 to -1, 0 to -1, 1 to 1, 65535 to 65535, 65536 to -1)
        for ((input, expected) in boundaries) {
            assertEquals(
                "Port $input",
                expected,
                EnterpriseProfileManager.parseManagedConfig(null, "   ", input).defaultPort,
            )
        }

        val empty = EnterpriseProfileManager.parseManagedConfig(null, "   ", 0)
        assertTrue(empty.preconfiguredAliases.isEmpty())
        assertNull(empty.defaultHost)
        assertEquals(-1, empty.defaultPort)
    }
}
