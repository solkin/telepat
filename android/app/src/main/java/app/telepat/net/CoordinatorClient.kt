package app.telepat.net

import android.util.Log
import app.telepat.crypto.PeerIdentity
import app.telepat.crypto.TelepatCrypto
import app.telepat.data.PeerStats
import app.telepat.data.StatsBar
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

sealed interface CoordinatorEvent {
    data class Authenticated(
        val peerId: String,
        val observedCountry: String,
        val stunPorts: List<Int>,
    ) : CoordinatorEvent

    data class AuthError(val code: String, val message: String) : CoordinatorEvent
    data class PeerOnline(val peer: RemotePeerPresence) : CoordinatorEvent
    data class PeerOffline(val peerId: String, val reason: String) : CoordinatorEvent
    data class PeerRoster(val peers: List<RemotePeerPresence>) : CoordinatorEvent
    data class PeerStatsReceived(val stats: List<PeerStats>) : CoordinatorEvent
    data class ThanksAck(val targetPeerId: String, val seq: Long) : CoordinatorEvent
    data class ThanksReceived(val totalThanks: Long, val delta: Long) : CoordinatorEvent
    data class ProtocolError(val code: String, val message: String) : CoordinatorEvent
}

data class RemotePeerPresence(
    val peerId: String,
    val displayName: String = "",
    val observedCountry: String,
    val exitReady: Boolean,
    val natType: String,
    val netKind: String,
    val hasIpv6: Boolean,
    val charging: Boolean,
    val loadPct: Int,
    val activeClients: Int,
    val maxClients: Int,
    val seq: Long,
    val expiresAt: Long,
)

enum class CoordLinkState {
    OFFLINE,
    CONNECTING,
    ONLINE,
    AUTH_ERROR,
}

/**
 * RFC-0001 WebSocket client for Telepat Coordinator (Control Plane ONLY — 0B Data Plane).
 */
class CoordinatorClient(
    private val scope: CoroutineScope,
    private val httpClient: OkHttpClient = defaultHttpClient(),
) {
    private val _linkState = MutableStateFlow(CoordLinkState.OFFLINE)
    val linkState: StateFlow<CoordLinkState> = _linkState.asStateFlow()

    private val _events = MutableSharedFlow<CoordinatorEvent>(extraBufferCapacity = 64)
    val events: SharedFlow<CoordinatorEvent> = _events.asSharedFlow()

    @Volatile
    private var webSocket: WebSocket? = null
    @Volatile
    private var currentUrl: String = ""
    @Volatile
    private var currentInvite: String = ""
    @Volatile
    private var currentIdentity: PeerIdentity? = null
    @Volatile
    private var reconnectJob: Job? = null

    private val presenceSeq = AtomicLong(System.currentTimeMillis() / 1000L)
    private val telemetrySeq = AtomicLong(System.currentTimeMillis() / 1000L)
    private val thanksSeq = AtomicLong(System.currentTimeMillis() / 1000L)

    fun connect(url: String, identity: PeerIdentity, inviteToken: String = "") {
        currentUrl = url.trim()
        currentIdentity = identity
        currentInvite = inviteToken.trim()
        disconnectInternal()
        if (currentUrl.isBlank()) return

        reconnectJob = scope.launch(Dispatchers.IO) {
            var backoffMs = 1_500L
            while (isActive) {
                if (_linkState.value == CoordLinkState.OFFLINE) {
                    openSocket(currentUrl, identity, currentInvite)
                }
                delay(backoffMs)
                if (_linkState.value == CoordLinkState.ONLINE) {
                    backoffMs = 1_500L
                } else {
                    backoffMs = (backoffMs * 2).coerceAtMost(30_000L)
                }
            }
        }
    }

    fun disconnect() {
        reconnectJob?.cancel()
        reconnectJob = null
        disconnectInternal()
    }

    private fun disconnectInternal() {
        webSocket?.close(1000, "client disconnect")
        webSocket = null
        _linkState.value = CoordLinkState.OFFLINE
    }

    private fun openSocket(url: String, identity: PeerIdentity, invite: String) {
        _linkState.value = CoordLinkState.CONNECTING
        val req = runCatching { Request.Builder().url(url).build() }.getOrElse {
            _linkState.value = CoordLinkState.OFFLINE
            return
        }
        val expectedHost = runCatching { URI(url).host.orEmpty() }.getOrDefault("localhost")

        webSocket = httpClient.newWebSocket(req, object : WebSocketListener() {
            override fun onMessage(ws: WebSocket, text: String) {
                handleMessage(ws, text, identity, expectedHost, invite)
            }

            override fun onClosing(ws: WebSocket, code: Int, reason: String) {
                ws.close(code, reason)
            }

            override fun onClosed(ws: WebSocket, code: Int, reason: String) {
                if (webSocket === ws) {
                    webSocket = null
                    if (_linkState.value != CoordLinkState.AUTH_ERROR) {
                        _linkState.value = CoordLinkState.OFFLINE
                    }
                }
            }

            override fun onFailure(ws: WebSocket, t: Throwable, response: Response?) {
                Log.d(TAG, "coordinator ws failure: ${t.message}")
                if (webSocket === ws) {
                    webSocket = null
                    _linkState.value = CoordLinkState.OFFLINE
                }
            }
        })
    }

    private fun handleMessage(
        ws: WebSocket,
        text: String,
        identity: PeerIdentity,
        fallbackDomain: String,
        invite: String,
    ) {
        val obj = runCatching { JSONObject(text) }.getOrNull() ?: return
        when (obj.optString("t")) {
            "auth_challenge" -> {
                val nonceB64 = obj.optString("nonce")
                val ts = obj.optLong("ts")
                val domain = obj.optString("domain").ifBlank { fallbackDomain }
                val chalBytes = runCatching { TelepatCrypto.decodeB64(nonceB64) }.getOrNull() ?: return
                val authSig = TelepatCrypto.sign(
                    identity.ikPriv,
                    TelepatCrypto.authSigningPayload(chalBytes, ts, domain),
                )
                val resp = JSONObject().apply {
                    put("t", "auth_response")
                    put("ik_pub", identity.ikPubB64)
                    put("ek_pub", identity.ekPubB64)
                    put("ek_valid_until", identity.ekValidUntil)
                    put("ek_sig", identity.ekSigB64)
                    put("auth_sig", TelepatCrypto.encodeB64(authSig))
                    put("proto_ver", 1)
                    if (invite.isNotBlank()) put("coord_invite", invite)
                }
                ws.send(resp.toString())
            }

            "auth_ok" -> {
                _linkState.value = CoordLinkState.ONLINE
                currentInvite = "" // One-time invite is now consumed
                val portsJson = obj.optJSONArray("stun_ports")
                val ports = buildList {
                    if (portsJson != null) {
                        for (i in 0 until portsJson.length()) add(portsJson.optInt(i))
                    }
                }
                _events.tryEmit(
                    CoordinatorEvent.Authenticated(
                        peerId = obj.optString("peer_id"),
                        observedCountry = obj.optString("observed_country", "ZZ"),
                        stunPorts = ports,
                    )
                )
            }

            "auth_error" -> {
                _linkState.value = CoordLinkState.AUTH_ERROR
                _events.tryEmit(
                    CoordinatorEvent.AuthError(
                        code = obj.optString("code", "unauthorized"),
                        message = obj.optString("message"),
                    )
                )
            }

            "peer_roster" -> {
                val arr = obj.optJSONArray("peers") ?: JSONArray()
                val list = buildList {
                    for (i in 0 until arr.length()) {
                        parsePresenceEntry(arr.optJSONObject(i))?.let(::add)
                    }
                }
                _events.tryEmit(CoordinatorEvent.PeerRoster(list))
            }

            "peer_online" -> {
                parsePresenceEntry(obj.optJSONObject("peer"))?.let {
                    _events.tryEmit(CoordinatorEvent.PeerOnline(it))
                }
            }

            "peer_offline" -> {
                _events.tryEmit(
                    CoordinatorEvent.PeerOffline(
                        peerId = obj.optString("peer_id"),
                        reason = obj.optString("reason"),
                    )
                )
            }

            "peer_stats_resp" -> {
                val arr = obj.optJSONArray("stats") ?: JSONArray()
                val list = buildList {
                    for (i in 0 until arr.length()) {
                        parseStatsSummary(arr.optJSONObject(i))?.let(::add)
                    }
                }
                _events.tryEmit(CoordinatorEvent.PeerStatsReceived(list))
            }

            "peer_thanks_ack" -> {
                _events.tryEmit(
                    CoordinatorEvent.ThanksAck(
                        targetPeerId = obj.optString("target_peer_id"),
                        seq = obj.optLong("seq"),
                    )
                )
            }

            "peer_thanks_received" -> {
                _events.tryEmit(
                    CoordinatorEvent.ThanksReceived(
                        totalThanks = obj.optLong("total_thanks"),
                        delta = obj.optLong("delta", 1L),
                    )
                )
            }

            "error", "signal_error" -> {
                _events.tryEmit(
                    CoordinatorEvent.ProtocolError(
                        code = obj.optString("code"),
                        message = obj.optString("message"),
                    )
                )
            }
        }
    }

    fun sendWatchPeers(peerIds: List<String>): Boolean {
        val ws = webSocket ?: return false
        val msg = JSONObject().apply {
            put("t", "watch_peers")
            put("peers", JSONArray(peerIds.take(256)))
        }
        return ws.send(msg.toString())
    }

    fun sendPresenceUpdate(
        identity: PeerIdentity,
        exitReady: Boolean,
        natType: String,
        netKind: String,
        hasIpv6: Boolean,
        charging: Boolean,
        loadPct: Int,
        activeClients: Int,
        maxClients: Int,
    ): Boolean {
        val ws = webSocket ?: return false
        val nowSec = System.currentTimeMillis() / 1000L
        val expiresAt = nowSec + 120L
        val seq = presenceSeq.incrementAndGet()
        val jcs = TelepatCrypto.canonicalPresenceJson(
            activeClients = activeClients,
            charging = charging,
            exitReady = exitReady,
            expiresAt = expiresAt,
            hasIpv6 = hasIpv6,
            loadPct = loadPct.coerceIn(0, 100),
            maxClients = maxClients,
            natType = natType,
            netKind = netKind,
            peerId = identity.peerId,
            seq = seq,
        )
        val sig = TelepatCrypto.sign(identity.ikPriv, TelepatCrypto.presenceSigningPayload(jcs))
        val raw = """{"t":"presence_update","descriptor":$jcs,"sig":"${TelepatCrypto.encodeB64(sig)}"}"""
        return ws.send(raw)
    }

    fun sendPeerStatsRequest(peerIds: List<String>): Boolean {
        val ws = webSocket ?: return false
        if (peerIds.isEmpty()) return false
        val msg = JSONObject().apply {
            put("t", "peer_stats_req")
            put("peers", JSONArray(peerIds.take(64)))
        }
        return ws.send(msg.toString())
    }

    fun sendTelemetryReport(
        identity: PeerIdentity,
        targetPeerId: String,
        bytesRx: Long,
        bytesTx: Long,
        periodSec: Int,
        rttP50Ms: Int,
        lossPct: Int,
        punchOk: Boolean,
        disconnectKind: String = "none",
    ): Boolean {
        val ws = webSocket ?: return false
        val seq = telemetrySeq.incrementAndGet()
        val windowEnd = System.currentTimeMillis() / 1000L
        val jcs = TelepatCrypto.canonicalTelemetryJson(
            bytesRx = bytesRx,
            bytesTx = bytesTx,
            disconnectKind = disconnectKind,
            lossPct = lossPct.coerceIn(0, 100),
            periodSec = periodSec.coerceIn(5, 300),
            punchOk = punchOk,
            reporterPeerId = identity.peerId,
            rttP50Ms = rttP50Ms.coerceIn(0, 30_000),
            seq = seq,
            targetPeerId = targetPeerId,
            windowEnd = windowEnd,
        )
        val sig = TelepatCrypto.sign(identity.ikPriv, TelepatCrypto.telemetrySigningPayload(jcs))
        val raw = """{"t":"telemetry_report","payload":$jcs,"sig":"${TelepatCrypto.encodeB64(sig)}"}"""
        return ws.send(raw)
    }

    fun sendPeerThanks(identity: PeerIdentity, targetPeerId: String): Boolean {
        val ws = webSocket ?: return false
        val seq = thanksSeq.incrementAndGet()
        val ts = System.currentTimeMillis() / 1000L
        val jcs = TelepatCrypto.canonicalThanksJson(
            fromPeerId = identity.peerId,
            seq = seq,
            targetPeerId = targetPeerId,
            ts = ts,
        )
        val sig = TelepatCrypto.sign(identity.ikPriv, TelepatCrypto.thanksSigningPayload(jcs))
        val raw = """{"t":"peer_thanks","payload":$jcs,"sig":"${TelepatCrypto.encodeB64(sig)}"}"""
        return ws.send(raw)
    }

    private fun parsePresenceEntry(obj: JSONObject?): RemotePeerPresence? {
        if (obj == null) return null
        val desc = obj.optJSONObject("descriptor") ?: return null
        val peerId = obj.optString("peer_id").ifBlank { desc.optString("peer_id") }
        if (peerId.length != 64) return null
        return RemotePeerPresence(
            peerId = peerId,
            observedCountry = obj.optString("observed_country", "ZZ"),
            exitReady = desc.optBoolean("exit_ready", false),
            natType = desc.optString("nat_type", "unknown"),
            netKind = desc.optString("net_kind", "unknown"),
            hasIpv6 = desc.optBoolean("has_ipv6", false),
            charging = desc.optBoolean("charging", false),
            loadPct = desc.optInt("load_pct", 0),
            activeClients = desc.optInt("active_clients", 0),
            maxClients = desc.optInt("max_clients", 3),
            seq = desc.optLong("seq", 0),
            expiresAt = desc.optLong("expires_at", 0),
        )
    }

    private fun parseStatsSummary(obj: JSONObject?): PeerStats? {
        if (obj == null) return null
        val peerId = obj.optString("peer_id")
        if (peerId.length != 64) return null
        val barsArr = obj.optJSONArray("bars") ?: JSONArray()
        val bars = buildList(barsArr.length()) {
            for (i in 0 until barsArr.length()) {
                val b = barsArr.optJSONObject(i) ?: continue
                add(
                    StatsBar(
                        ts = b.optLong("ts"),
                        qualityPct = b.optInt("quality_pct"),
                        speedKbps = b.optLong("speed_kbps"),
                        bytes = b.optLong("bytes"),
                        rttMs = b.optInt("rtt_ms"),
                        onlinePct = b.optInt("online_pct"),
                        samples = b.optInt("samples"),
                    )
                )
            }
        }
        return PeerStats(
            peerId = peerId,
            qualityPct = obj.optInt("quality_pct"),
            confidencePct = obj.optInt("confidence_pct"),
            onlinePct = obj.optInt("online_pct"),
            recentSpeedKbps = obj.optLong("recent_speed_kbps"),
            peakSpeedKbps = obj.optLong("peak_speed_kbps"),
            totalBytesWindow = obj.optLong("total_bytes_window"),
            totalBytesAll = obj.optLong("total_bytes_all"),
            medianRttMs = obj.optInt("median_rtt_ms"),
            lossPct = obj.optInt("loss_pct"),
            punchSuccessPct = obj.optInt("punch_success_pct"),
            hardDropsWindow = obj.optInt("hard_drops_window"),
            gracefulDrainsWin = obj.optInt("graceful_drains_win"),
            uniqueReporters = obj.optInt("unique_reporters"),
            thanksCount = obj.optLong("thanks_count"),
            bucketSec = obj.optInt("bucket_sec", 300),
            bars = bars,
        )
    }

    companion object {
        private const val TAG = "TelepatCoord"

        fun defaultHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.SECONDS)
            .pingInterval(25, TimeUnit.SECONDS)
            .build()
    }
}
