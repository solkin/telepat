package app.telepat.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BandwidthLimiterTest {

    @Test
    fun enforcesOptimal15MbpsSpeedCapAndAllowsUnlimited() {
        var nowNs = 1_000_000_000L
        val limiter = BandwidthLimiter(speedLimitMbps = 15, nowNanosFn = { nowNs })

        // Burst (0.25s * 1.875 MB/s = ~468 KB) passes immediately.
        assertEquals(0L, limiter.reserveWaitMs(200_000))
        assertEquals(0L, limiter.reserveWaitMs(200_000))

        // Exceeding burst yields non-zero wait time.
        val wait = limiter.reserveWaitMs(500_000)
        assertTrue("expected throttle wait > 0ms, got $wait", wait > 0L)

        // Unlimited (0 Mbps) never throttles.
        limiter.updateLimitMbps(0)
        assertEquals(0L, limiter.reserveWaitMs(10_000_000))
    }
}
