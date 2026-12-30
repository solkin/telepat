package app.telepat.service

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class VpnSessionRunnerTest {

    @Test
    fun invalidatesStaleSessionOnStopAndRestart() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = TestScope(dispatcher)
        val net = MutableStateFlow(true)
        var attempts = 0
        var lastId = 0L

        val runner = VpnSessionRunner(
            scope = scope,
            networkAvailable = net,
            initialBackoffMs = 500L,
            connectAndRun = { id ->
                attempts++
                lastId = id
                throw RuntimeException("simulated transient failure")
            },
            isConnected = { false },
            onStatusConnecting = {},
            onConnectError = { _, _ -> },
        )

        var startedId = 0L
        assertTrue(runner.start { startedId = it })
        scope.runCurrent()
        assertEquals(1, attempts)
        assertEquals(startedId, lastId)

        val restartedId = runner.restart {}
        assertFalse(runner.isCurrentSession(startedId))
        assertTrue(runner.isCurrentSession(restartedId))

        runner.stop()
        assertFalse(runner.isCurrentSession(restartedId))
        val attemptsAfterStop = attempts
        scope.advanceTimeBy(5_000L)
        assertEquals(attemptsAfterStop, attempts)
    }
}
