package app.telepat.net

/**
 * Thread-safe token bucket enforcing Seeder speed limit (default 15 Mbps so mobile radio
 * and CPU stay cool without overheating). Setting speedLimitMbps = 0 disables throttling.
 */
class BandwidthLimiter(
    speedLimitMbps: Int,
    private val nowNanosFn: () -> Long = System::nanoTime,
) {
    @Volatile
    private var bytesPerSec: Double = mbpsToBytesPerSec(speedLimitMbps)
    private var burstBytes: Double = (bytesPerSec * 0.25).coerceAtLeast(32_768.0)
    private var availableTokens: Double = burstBytes
    private var lastRefillNanos: Long = nowNanosFn()
    private val lock = Any()

    fun updateLimitMbps(speedLimitMbps: Int) {
        synchronized(lock) {
            bytesPerSec = mbpsToBytesPerSec(speedLimitMbps)
            burstBytes = (bytesPerSec * 0.25).coerceAtLeast(32_768.0)
            if (availableTokens > burstBytes) availableTokens = burstBytes
            lastRefillNanos = nowNanosFn()
        }
    }

    /**
     * Reserves [bytes] from the bucket and returns milliseconds the caller should wait
     * (0 if immediate). Non-blocking so coroutines can call `delay(waitMs)`.
     */
    fun reserveWaitMs(bytes: Int): Long {
        if (bytes <= 0) return 0L
        synchronized(lock) {
            val rate = bytesPerSec
            if (rate <= 0.0) return 0L

            val now = nowNanosFn()
            val elapsedSec = ((now - lastRefillNanos).coerceAtLeast(0L)) / 1_000_000_000.0
            if (elapsedSec > 0.0) {
                availableTokens = (availableTokens + elapsedSec * rate).coerceAtMost(burstBytes)
                lastRefillNanos = now
            }

            availableTokens -= bytes
            if (availableTokens >= 0.0) return 0L
            val deficit = -availableTokens
            return ((deficit / rate) * 1000.0).toLong().coerceAtLeast(1L)
        }
    }

    companion object {
        private fun mbpsToBytesPerSec(mbps: Int): Double =
            if (mbps <= 0) 0.0 else (mbps.toDouble() * 1_000_000.0) / 8.0
    }
}
