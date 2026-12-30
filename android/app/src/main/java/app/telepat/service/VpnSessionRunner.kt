package app.telepat.service

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicLong

/**
 * Manages VPN / Seeder session lifecycle with monotonic session IDs and exponential backoff.
 * Stale coroutines cannot mutate state or trigger reconnects
 * after stop()/restart().
 */
internal class VpnSessionRunner(
    private val scope: CoroutineScope,
    private val networkAvailable: StateFlow<Boolean>,
    private val initialBackoffMs: Long = 1_000L,
    private val maxBackoffMs: Long = 60_000L,
    private val connectAndRun: suspend (sessionId: Long) -> Unit,
    private val isConnected: () -> Boolean,
    private val onStatusConnecting: (sessionId: Long) -> Unit,
    private val onConnectError: (sessionId: Long, error: Exception) -> Unit,
) {
    private val sessionId = AtomicLong(0L)
    @Volatile
    private var connectJob: Job? = null
    @Volatile
    private var lastJob: Job? = null

    fun isCurrentSession(id: Long): Boolean = sessionId.get() == id

    fun start(onStarting: (sessionId: Long) -> Unit): Boolean {
        if (connectJob?.isActive == true) return false
        val id = sessionId.incrementAndGet()
        val previousJob = lastJob
        onStarting(id)
        launchSession(id, previousJob)
        return true
    }

    fun restart(onRestarting: (sessionId: Long) -> Unit): Long {
        val id = sessionId.incrementAndGet()
        val previousJob = connectJob ?: lastJob
        connectJob?.cancel()
        connectJob = null
        onRestarting(id)
        launchSession(id, previousJob)
        return id
    }

    fun stop(invalidateLocked: (() -> Unit) -> Unit = { it() }) {
        invalidateLocked { sessionId.incrementAndGet() }
        val activeJob = connectJob
        connectJob = null
        activeJob?.cancel()
    }

    private fun launchSession(id: Long, previousJob: Job?) {
        val job = scope.launch {
            previousJob?.join()
            connectWithRetry(id)
        }
        connectJob = job
        lastJob = job
    }

    private suspend fun connectWithRetry(id: Long) {
        var backoff = initialBackoffMs
        while (currentCoroutineContext().isActive && isCurrentSession(id)) {
            try {
                if (!networkAvailable.value) {
                    onStatusConnecting(id)
                    networkAvailable.first { it }
                    if (!isCurrentSession(id)) return
                    backoff = initialBackoffMs
                }
                onStatusConnecting(id)
                connectAndRun(id)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!currentCoroutineContext().isActive || !isCurrentSession(id)) {
                    return
                }
                val wasConnected = isConnected()
                onConnectError(id, e)
                if (wasConnected) backoff = initialBackoffMs
                delay(backoff)
                backoff = (backoff * 2).coerceAtMost(maxBackoffMs)
            }
        }
    }
}
