package app.telepat.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SeederRankTest {

    @Test
    fun rankProgressAndDefaultLimits() {
        // Default limits: Unlimited volume (0), optimal 15 Mbps speed cap,
        // Wi-Fi-only OFF, pause-on-foreign-VPN OFF.
        val def = SeederLimits()
        assertTrue(def.isVolumeUnlimited)
        assertEquals(15, def.speedLimitMbps)
        assertFalse(def.wifiOnly)
        assertFalse(def.chargingOnly)
        assertFalse(def.pauseOnForeignVpn)
        assertEquals(25, def.minBatteryPct)

        // Fresh seeder -> Spark, 0%.
        val (r0, p0) = SeederRank.forStats(0L, 0L)
        assertEquals(SeederRank.SPARK, r0)
        assertEquals(0, p0)

        // 250 MB seeded + 10 thanks (= 500 pts) -> Bridge, 0%.
        val (r1, p1) = SeederRank.forStats(250L * 1_048_576L, 10L)
        assertEquals(SeederRank.BRIDGE, r1)
        assertEquals(0, p1)

        // Huge contribution -> Guardian, 100%.
        val (rMax, pMax) = SeederRank.forStats(40_000L * 1_048_576L, 200L)
        assertEquals(SeederRank.GUARDIAN, rMax)
        assertEquals(100, pMax)
    }

    @Test
    fun seedPolicyDefaultsAllowCellularAndForeignVpn() {
        val def = SeederLimits()
        val cellularOverVpn = SeedEnvironment(
            isWifiConnected = false,
            isCharging = false,
            batteryPct = 60,
            hasForeignVpn = true,
            isOwnVpnActive = false,
            sessionSeededBytes = 500L * 1_048_576L,
        )
        assertNull(SeedPolicy.evaluatePauseReason(def, cellularOverVpn))
    }

    @Test
    fun seedPolicyForeignVpnPauseRespectsOptInAndOwnDualMode() {
        val limits = SeederLimits(pauseOnForeignVpn = true)
        val foreignEnv = SeedEnvironment(
            isWifiConnected = true,
            isCharging = false,
            batteryPct = 80,
            hasForeignVpn = true,
            isOwnVpnActive = false,
            sessionSeededBytes = 0L,
        )
        assertEquals(SeedPolicy.PAUSE_FOREIGN_VPN, SeedPolicy.evaluatePauseReason(limits, foreignEnv))
        assertEquals(0x13, SeedPolicy.drainCodeForPause(SeedPolicy.PAUSE_FOREIGN_VPN))

        // Own Telepat VPN active (Dual-Mode) must NEVER trigger foreign_vpn pause!
        val dualModeEnv = foreignEnv.copy(isOwnVpnActive = true)
        assertNull(SeedPolicy.evaluatePauseReason(limits, dualModeEnv))
    }

    @Test
    fun seedPolicyAllPauseConditionsAndEdgeCases() {
        val baseEnv = SeedEnvironment(
            isWifiConnected = true,
            isCharging = false,
            batteryPct = 80,
            hasForeignVpn = false,
            isOwnVpnActive = false,
            sessionSeededBytes = 0L,
        )

        // Wi-Fi only
        assertEquals(
            SeedPolicy.PAUSE_WIFI_ONLY,
            SeedPolicy.evaluatePauseReason(SeederLimits(wifiOnly = true), baseEnv.copy(isWifiConnected = false)),
        )
        assertNull(SeedPolicy.evaluatePauseReason(SeederLimits(wifiOnly = true), baseEnv.copy(isWifiConnected = true)))

        // Charging only
        assertEquals(
            SeedPolicy.PAUSE_CHARGING_ONLY,
            SeedPolicy.evaluatePauseReason(SeederLimits(chargingOnly = true), baseEnv.copy(isCharging = false)),
        )
        assertNull(SeedPolicy.evaluatePauseReason(SeederLimits(chargingOnly = true), baseEnv.copy(isCharging = true)))

        // Low battery pauses only when NOT charging
        assertEquals(
            SeedPolicy.PAUSE_LOW_BATTERY,
            SeedPolicy.evaluatePauseReason(SeederLimits(minBatteryPct = 25), baseEnv.copy(batteryPct = 24, isCharging = false)),
        )
        assertNull(
            SeedPolicy.evaluatePauseReason(SeederLimits(minBatteryPct = 25), baseEnv.copy(batteryPct = 25, isCharging = false)),
        )
        assertNull(
            SeedPolicy.evaluatePauseReason(SeederLimits(minBatteryPct = 25), baseEnv.copy(batteryPct = 10, isCharging = true)),
        )
        assertEquals(0x11, SeedPolicy.drainCodeForPause(SeedPolicy.PAUSE_LOW_BATTERY))

        // Volume limit triggers at exact cap (>= limitBytes)
        val capLimits = SeederLimits(dailyVolumeLimitMb = 500L)
        assertNull(SeedPolicy.evaluatePauseReason(capLimits, baseEnv.copy(sessionSeededBytes = 500L * 1_048_576L - 1L)))
        assertEquals(
            SeedPolicy.PAUSE_VOLUME_LIMIT,
            SeedPolicy.evaluatePauseReason(capLimits, baseEnv.copy(sessionSeededBytes = 500L * 1_048_576L)),
        )
        assertEquals(0x12, SeedPolicy.drainCodeForPause(SeedPolicy.PAUSE_VOLUME_LIMIT))
        assertEquals(0x10, SeedPolicy.drainCodeForPause(null))
    }
}
