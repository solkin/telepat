package app.telepat.net

import java.net.URI

/**
 * Validates Coordinator WebSocket URLs to prevent cleartext ws:// downgrade attacks
 * in release builds (via deep links or settings).
 */
object CoordinatorUrlValidator {
    fun isAllowed(rawUrl: String, allowCleartext: Boolean): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.length > 2048) return false
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase() ?: return false
        val host = uri.host?.lowercase()?.takeIf { it.isNotBlank() } ?: return false
        if (uri.userInfo != null) return false
        return when (scheme) {
            "wss" -> true
            "ws" -> allowCleartext || isLoopbackHost(host)
            else -> false
        }
    }

    private fun isLoopbackHost(host: String): Boolean =
        host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
}
