package app.telepat.service

import java.util.Locale
import java.util.concurrent.atomic.AtomicLong

class TrafficStats {
    private val tx = AtomicLong(0L)
    private val rx = AtomicLong(0L)

    fun addTx(bytes: Long) {
        if (bytes > 0L) tx.addAndGet(bytes)
    }

    fun addRx(bytes: Long) {
        if (bytes > 0L) rx.addAndGet(bytes)
    }

    fun reset() {
        tx.set(0L)
        rx.set(0L)
    }

    val txBytes: Long get() = tx.get()
    val rxBytes: Long get() = rx.get()
}

object TrafficFormatter {
    fun formatBytes(bytes: Long): String {
        val safe = bytes.coerceAtLeast(0L)
        if (safe < 1024L) return "$safe B"
        val units = arrayOf("KB", "MB", "GB", "TB")
        var value = safe / 1024.0
        var idx = 0
        while (value >= 1024.0 && idx < units.lastIndex) {
            value /= 1024.0
            idx++
        }
        return when {
            value >= 100.0 -> String.format(Locale.US, "%.0f %s", value, units[idx])
            value >= 10.0 -> String.format(Locale.US, "%.1f %s", value, units[idx])
            else -> String.format(Locale.US, "%.2f %s", value, units[idx])
        }
    }

    fun formatSpeedKbps(kbps: Long): String {
        val safe = kbps.coerceAtLeast(0L)
        return when {
            safe >= 1000L -> String.format(Locale.US, "%.1f Mbps", safe / 1000.0)
            else -> "$safe kbps"
        }
    }

    fun formatSpeedBps(bytesPerSec: Long): String =
        formatSpeedKbps((bytesPerSec.coerceAtLeast(0L) * 8L) / 1000L)
}
