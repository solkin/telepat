package app.telepat.net

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CoordinatorUrlValidatorTest {

    @Test
    fun releaseAllowsOnlyWssAndLoopbackWs() {
        assertTrue(CoordinatorUrlValidator.isAllowed("wss://telepat.app/v1/ws", allowCleartext = false))
        assertTrue(CoordinatorUrlValidator.isAllowed("wss://coord.example.org:8443/v1/ws", allowCleartext = false))
        assertTrue(CoordinatorUrlValidator.isAllowed("ws://127.0.0.1:18880/v1/ws", allowCleartext = false))
        assertTrue(CoordinatorUrlValidator.isAllowed("ws://localhost:8080/v1/ws", allowCleartext = false))

        assertFalse(CoordinatorUrlValidator.isAllowed("ws://evil.com/v1/ws", allowCleartext = false))
        assertFalse(CoordinatorUrlValidator.isAllowed("ws://192.168.1.10:8080/v1/ws", allowCleartext = false))
        assertFalse(CoordinatorUrlValidator.isAllowed("http://telepat.app/v1/ws", allowCleartext = false))
        assertFalse(CoordinatorUrlValidator.isAllowed("https://telepat.app/v1/ws", allowCleartext = false))
        assertFalse(CoordinatorUrlValidator.isAllowed("wss://user:pass@telepat.app/v1/ws", allowCleartext = false))
        assertFalse(CoordinatorUrlValidator.isAllowed("", allowCleartext = false))
    }

    @Test
    fun debugAllowsCleartextWs() {
        assertTrue(CoordinatorUrlValidator.isAllowed("ws://192.168.1.10:8080/v1/ws", allowCleartext = true))
        assertFalse(CoordinatorUrlValidator.isAllowed("javascript:alert(1)", allowCleartext = true))
    }
}
