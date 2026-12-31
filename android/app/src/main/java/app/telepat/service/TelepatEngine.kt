package app.telepat.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.ParcelFileDescriptor
import android.util.Log
import java.net.Inet4Address
import app.telepat.core.mobile.CoreCallbacks
import app.telepat.core.mobile.Mobile
import app.telepat.core.mobile.TelepatCore
import app.telepat.crypto.PeerIdentity
import app.telepat.crypto.TelepatCrypto
import app.telepat.data.AppSettingsSnapshot
import app.telepat.data.ClientConnectionState
import app.telepat.data.ConnectedClientInfo
import app.telepat.data.CountryDirectory
import app.telepat.data.PeerConnectionPolicy
import app.telepat.data.PeerNode
import app.telepat.data.PeerStats
import app.telepat.data.SeedEnvironment
import app.telepat.data.SeedPolicy
import app.telepat.data.SeedState
import app.telepat.data.StatsBar
import app.telepat.data.TelepatPrefs
import app.telepat.data.ThanksRecord
import app.telepat.data.TrustedPeer
import app.telepat.data.VpnStatus
import app.telepat.net.CoordLinkState
import app.telepat.net.RemotePeerPresence
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject

sealed interface EngineFeedback {
    data class ThanksSent(val peerName: String) : EngineFeedback
    data class ThanksCooldown(val message: String) : EngineFeedback
    data class ThanksReceived(val totalThanks: Long) : EngineFeedback
    data class PeerFailover(val peerName: String, val flagEmoji: String, val countryName: String) : EngineFeedback
    data class FriendMutualAdded(val peerName: String) : EngineFeedback
    data class FriendPaired(val peerName: String) : EngineFeedback
    data class CoordinatorError(val code: String, val message: String) : EngineFeedback
}

sealed interface ImportFriendResult {
    data class Added(val name: String, val peerId: String, val isMutual: Boolean) : ImportFriendResult
    data object SelfInvite : ImportFriendResult
    data object InvalidUri : ImportFriendResult
}

/**
 * Process-wide engine backed by the native Go Core (telepat-core.aar):
 *  - Single UDP socket shared across Dual-Port STUN, HMAC Hole Punching, and mTLS 1.3 QUIC
 *  - Dual-Mode: Client VPN (gVisor netstack + Primary/Hot Standby failover) AND Seeding Exit simultaneously
 *  - Zero-Trust Ed25519 Coordinator signaling, peer quality 12-bar histograms, and anonymous thanks
 */
class TelepatEngine(
    private val appContext: Context,
    val prefs: TelepatPrefs,
) {
    companion object {
        private const val TAG = "TelepatEngine"
    }

    private data class AppliedExitPolicy(
        val enabled: Boolean,
        val rateMbps: Int,
        val dailyLimitMb: Long,
        val maxClients: Int,
    )

    private data class AppliedNetworkState(
        val isWifi: Boolean,
        val dnsServer: String,
    )

    private data class AppliedBatteryState(
        val pct: Int,
        val charging: Boolean,
    )

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val coreLock = Any()

    @Volatile
    private var goCore: TelepatCore? = null

    private var lastAppliedExitPolicy: AppliedExitPolicy? = null
    private var lastAppliedPublicExit: Boolean? = null
    private var lastAppliedNetwork: AppliedNetworkState? = null
    private var lastAppliedSubnets: String? = null
    private var lastAppliedBattery: AppliedBatteryState? = null
    private var lastAppliedForeignVpn: Boolean? = null

    private val _coordLinkState = MutableStateFlow(CoordLinkState.OFFLINE)
    val coordLinkState: StateFlow<CoordLinkState> = _coordLinkState.asStateFlow()

    private val _identity = MutableStateFlow<PeerIdentity?>(null)
    val identity: StateFlow<PeerIdentity?> = _identity.asStateFlow()

    private val _observedCountry = MutableStateFlow("ZZ")
    val observedCountry: StateFlow<String> = _observedCountry.asStateFlow()

    private val _natType = MutableStateFlow("unknown")
    val natType: StateFlow<String> = _natType.asStateFlow()

    private val _peers = MutableStateFlow<List<PeerNode>>(emptyList())
    val peers: StateFlow<List<PeerNode>> = _peers.asStateFlow()

    private val _selectedPeerId = MutableStateFlow<String?>(null)
    val selectedPeerId: StateFlow<String?> = _selectedPeerId.asStateFlow()

    private val _clientState = MutableStateFlow(ClientConnectionState())
    val clientState: StateFlow<ClientConnectionState> = _clientState.asStateFlow()

    private val _seedState = MutableStateFlow(SeedState())
    val seedState: StateFlow<SeedState> = _seedState.asStateFlow()

    private val _feedback = MutableSharedFlow<EngineFeedback>(extraBufferCapacity = 16)
    val feedback: SharedFlow<EngineFeedback> = _feedback.asSharedFlow()

    private val remotePresence = mutableMapOf<String, RemotePeerPresence>()
    private val publicPresence = mutableMapOf<String, RemotePeerPresence>()
    private val remoteStats = mutableMapOf<String, PeerStats>()
    private val syncedTrustedIds = mutableSetOf<String>()
    private val syncedRevokedIds = mutableSetOf<String>()

    @Volatile
    private var latestSettings = AppSettingsSnapshot()
    @Volatile
    private var pendingDrainReason: Int = 0x10
    @Volatile
    private var manualTargetPeerId: String? = null
    private var lastCoordUrl: String = ""
    private var lastCoordInvite: String = ""
    private var lastDeviceName: String = ""
    private var lastVpnRx: Long = 0L
    private var lastVpnTx: Long = 0L
    private var lastSeededRxBytes: Long = 0L
    private var lastSeededTxBytes: Long = 0L
    private var pendingDailyBytes: Long = 0L
    private var lastDailyFlushMs: Long = 0L

    @Volatile
    var isWifiConnected: Boolean = true
    @Volatile
    var isCharging: Boolean = false
    @Volatile
    var batteryPct: Int = 100
    @Volatile
    var hasForeignVpn: Boolean = false
    @Volatile
    var isOwnVpnTunOpen: Boolean = false
    @Volatile
    var activeDnsServer: String = "1.1.1.1:53"
    @Volatile
    var activeLocalSubnets: String = ""

    private val coreCallbacks = object : CoreCallbacks {
        override fun onCoordinatorState(connected: Boolean, country: String, errMsg: String) {
            _coordLinkState.value = if (connected) CoordLinkState.ONLINE else CoordLinkState.OFFLINE
            if (connected) {
                if (country.isNotBlank() && country != _observedCountry.value) {
                    _observedCountry.value = country
                    rebuildPeersList()
                }
                scope.launch { prefs.clearConsumedInvite() }
                refreshNatFromSnapshot()
            } else {
                // Clear stale presence caches so offline/unreachable peers cannot be dialed while
                // disconnected from Coordinator (any active direct P2P QUIC session remains intact).
                synchronized(remotePresence) { remotePresence.clear() }
                synchronized(publicPresence) { publicPresence.clear() }
                rebuildPeersList()
                if (errMsg.isNotBlank() && !errMsg.contains("closing")) {
                    Log.w(TAG, "Coordinator disconnected: $errMsg")
                    if (errMsg.contains("rejected") || errMsg.contains("invite")) {
                        _feedback.tryEmit(EngineFeedback.CoordinatorError("auth", errMsg))
                    }
                }
            }
        }

        override fun onPeerOnline(peerJSON: String) {
            runCatching {
                val p = parsePresenceJson(JSONObject(peerJSON))
                synchronized(remotePresence) { remotePresence[p.peerId] = p }
                rebuildPeersList()
                goCore?.requestPeerStats()
            }
        }

        override fun onPeerOffline(peerID: String, reason: String) {
            synchronized(remotePresence) { remotePresence.remove(peerID) }
            rebuildPeersList()
        }

        override fun onPublicRoster(peersJSON: String) {
            runCatching {
                val arr = JSONArray(peersJSON)
                val next = mutableMapOf<String, RemotePeerPresence>()
                for (i in 0 until arr.length()) {
                    val p = parsePresenceJson(arr.getJSONObject(i))
                    if (p.exitReady) {
                        next[p.peerId] = p
                    }
                }
                synchronized(publicPresence) {
                    publicPresence.clear()
                    publicPresence.putAll(next)
                }
                rebuildPeersList()
                goCore?.requestPeerStats()
            }
        }

        override fun onPublicPeerOnline(peerJSON: String) {
            runCatching {
                val p = parsePresenceJson(JSONObject(peerJSON))
                synchronized(publicPresence) {
                    if (p.exitReady) {
                        publicPresence[p.peerId] = p
                    } else {
                        publicPresence.remove(p.peerId)
                    }
                }
                rebuildPeersList()
                goCore?.requestPeerStats()
            }
        }

        override fun onPublicPeerOffline(peerID: String, reason: String) {
            synchronized(publicPresence) { publicPresence.remove(peerID) }
            rebuildPeersList()
        }

        override fun onPeerStats(statsJSON: String) {
            runCatching {
                val root = JSONObject(statsJSON)
                val arr = root.optJSONArray("stats") ?: root.optJSONArray("peers") ?: return
                val parsed = mutableListOf<PeerStats>()
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val barsArr = o.optJSONArray("bars")
                    val bars = mutableListOf<StatsBar>()
                    if (barsArr != null) {
                        for (b in 0 until barsArr.length()) {
                            val bo = barsArr.getJSONObject(b)
                            bars += StatsBar(
                                ts = bo.optLong("ts"),
                                qualityPct = bo.optInt("quality_pct"),
                                speedKbps = bo.optLong("speed_kbps"),
                                bytes = bo.optLong("bytes"),
                                rttMs = bo.optInt("rtt_ms"),
                                onlinePct = bo.optInt("online_pct"),
                                samples = bo.optInt("samples"),
                            )
                        }
                    }
                    parsed += PeerStats(
                        peerId = o.getString("peer_id"),
                        qualityPct = o.optInt("quality_pct"),
                        confidencePct = o.optInt("confidence_pct"),
                        onlinePct = o.optInt("online_pct"),
                        recentSpeedKbps = o.optLong("recent_speed_kbps"),
                        peakSpeedKbps = o.optLong("peak_speed_kbps"),
                        totalBytesWindow = o.optLong("total_bytes_window"),
                        totalBytesAll = o.optLong("total_bytes_all"),
                        medianRttMs = o.optInt("median_rtt_ms"),
                        lossPct = o.optInt("loss_pct"),
                        punchSuccessPct = o.optInt("punch_success_pct"),
                        hardDropsWindow = o.optInt("hard_drops_window"),
                        gracefulDrainsWin = o.optInt("graceful_drains_win", o.optInt("graceful_drains_window")),
                        uniqueReporters = o.optInt("unique_reporters"),
                        thanksCount = o.optLong("thanks_count"),
                        bucketSec = o.optInt("bucket_sec", 300),
                        bars = bars,
                    )
                }
                synchronized(remoteStats) {
                    for (s in parsed) remoteStats[s.peerId] = s
                }
                val selfId = _identity.value?.peerId
                val selfStats = parsed.firstOrNull { it.peerId == selfId }
                if (selfStats != null) {
                    val selfJson = (0 until arr.length())
                        .asSequence()
                        .map { arr.getJSONObject(it) }
                        .firstOrNull { it.optString("peer_id") == selfId }
                    val recentThanksArr = selfJson?.optJSONArray("recent_thanks")
                    val thanksEvents = buildList {
                        if (recentThanksArr != null) {
                            for (k in 0 until recentThanksArr.length()) {
                                val to = recentThanksArr.optJSONObject(k) ?: continue
                                val ts = to.optLong("ts", 0L)
                                if (ts > 0L) {
                                    add(
                                        ThanksRecord(
                                            fromName = to.optString("from_name", "").trim(),
                                            fromCountry = to.optString("from_country", "ZZ").ifBlank { "ZZ" },
                                            tsSec = ts,
                                        )
                                    )
                                }
                            }
                        }
                    }
                    scope.launch {
                        prefs.updateThanksCount(selfStats.thanksCount)
                        if (thanksEvents.isNotEmpty()) {
                            prefs.recordThanksEvents(thanksEvents)
                        }
                    }
                    _seedState.update { cur ->
                        cur.copy(
                            thanksCount = maxOf(cur.thanksCount, selfStats.thanksCount),
                            lifetimeSeededBytes = maxOf(cur.lifetimeSeededBytes, selfStats.totalBytesAll),
                            bars = if (selfStats.bars.isNotEmpty()) selfStats.bars else cur.bars,
                        )
                    }
                }
                rebuildPeersList()
            }
        }

        override fun onTunnelState(
            state: String,
            primaryPeerID: String,
            standbyPeerID: String,
            rttMS: Long,
            detail: String,
        ) {
            Log.i(TAG, "Tunnel state=$state primary=${primaryPeerID.take(12)} standby=${standbyPeerID.take(12)} rtt=${rttMS}ms detail=$detail")
            val status = when (state) {
                "CONNECTED" -> VpnStatus.CONNECTED
                "CONNECTING" -> VpnStatus.CONNECTING
                "DEGRADED" -> VpnStatus.FAILOVER
                else -> VpnStatus.DISCONNECTED
            }
            val peerList = _peers.value
            val prevState = _clientState.value
            val prevActiveId = prevState.activePeer?.peerId
            val primary = peerList.firstOrNull { it.peerId == primaryPeerID } ?: prevState.activePeer
            val standbyName = peerList.firstOrNull { it.peerId == standbyPeerID }?.name
            val transport = buildString {
                append(if (primary?.hasIpv6 == true) "Direct P2P IPv6 • QUIC" else "Direct P2P • QUIC")
                if (rttMS > 0) append(" • ${rttMS}ms")
            }
            if (primary != null && status == VpnStatus.CONNECTED) {
                if (primary.peerId == manualTargetPeerId) {
                    manualTargetPeerId = null
                } else if (prevState.status != VpnStatus.DISCONNECTED &&
                    !prevActiveId.isNullOrBlank() &&
                    primary.peerId != prevActiveId
                ) {
                    manualTargetPeerId = null
                    // Keep persisted user-selected peer/country intact across involuntary failovers
                    // so automatic country return and future reconnects still honor the user's choice.
                    _feedback.tryEmit(
                        EngineFeedback.PeerFailover(
                            peerName = primary.name,
                            flagEmoji = primary.flagEmoji,
                            countryName = primary.countryDisplayName,
                        )
                    )
                }
            }
            _clientState.update { cur ->
                cur.copy(
                    status = status,
                    activePeer = if (status == VpnStatus.DISCONNECTED) cur.activePeer else primary,
                    standbyPeerName = standbyName,
                    transportLabel = transport,
                    connectedSinceMs = if (status == VpnStatus.CONNECTED && cur.status != VpnStatus.CONNECTED) {
                        System.currentTimeMillis()
                    } else {
                        cur.connectedSinceMs
                    },
                )
            }
        }

        override fun onTrafficUpdate(
            vpnRxBytes: Long,
            vpnTxBytes: Long,
            seededRxBytes: Long,
            seededTxBytes: Long,
            activeClients: Long,
        ) {
            val rxDelta = (vpnRxBytes - lastVpnRx).coerceAtLeast(0L)
            val txDelta = (vpnTxBytes - lastVpnTx).coerceAtLeast(0L)
            val seedRxDelta = (seededRxBytes - lastSeededRxBytes).coerceAtLeast(0L)
            val seedTxDelta = (seededTxBytes - lastSeededTxBytes).coerceAtLeast(0L)
            val seedDelta = seedRxDelta + seedTxDelta
            val seededBytes = seededRxBytes + seededTxBytes
            lastVpnRx = vpnRxBytes
            lastVpnTx = vpnTxBytes
            lastSeededRxBytes = seededRxBytes
            lastSeededTxBytes = seededTxBytes

            _clientState.update { cur ->
                cur.copy(
                    sessionRxBytes = vpnRxBytes,
                    sessionTxBytes = vpnTxBytes,
                    rxSpeedBps = rxDelta,
                    txSpeedBps = txDelta,
                )
            }
            if (seedDelta > 0L) {
                scope.launch { prefs.addSeededBytes(seedDelta) }
                val nowMs = System.currentTimeMillis()
                pendingDailyBytes += seedDelta
                if (lastDailyFlushMs == 0L || pendingDailyBytes >= 16_384L || nowMs - lastDailyFlushMs >= 2_000L) {
                    val flushBytes = pendingDailyBytes
                    pendingDailyBytes = 0L
                    lastDailyFlushMs = nowMs
                    val todayIso = java.time.LocalDate.now().toString()
                    scope.launch { prefs.recordDailySeedBytes(todayIso, flushBytes) }
                }
            }
            _seedState.update { cur ->
                val nowSec = System.currentTimeMillis() / 1000L
                val updatedBars = if (cur.active || seedDelta > 0L) {
                    appendLocalSeedBar(cur.bars, nowSec, seedDelta, seedDelta)
                } else {
                    cur.bars
                }
                cur.copy(
                    connectedFriends = activeClients.toInt(),
                    connectedClients = if (activeClients <= 0L) emptyList() else cur.connectedClients,
                    sessionSeededBytes = seededBytes,
                    lifetimeSeededBytes = cur.lifetimeSeededBytes + seedDelta,
                    currentSpeedBps = seedDelta,
                    rxSpeedBps = seedRxDelta,
                    txSpeedBps = seedTxDelta,
                    bars = updatedBars,
                )
            }
            if (seedDelta > 0L) {
                val curSeed = _seedState.value
                if (curSeed.enabled && curSeed.active && evaluateSeedPauseReason() != null) {
                    syncExitPolicyToCore()
                }
            }
        }

        override fun onConnectedClients(clientsJSON: String) {
            runCatching {
                val arr = JSONArray(clientsJSON)
                val trustedById = latestSettings.trustedPeers.associateBy { it.peerId }
                val parsed = buildList(arr.length()) {
                    for (i in 0 until arr.length()) {
                        val o = arr.getJSONObject(i)
                        val pid = o.getString("peer_id")
                        val isPub = o.optBoolean("is_public", false)
                        val remoteName = o.optString("display_name", "").trim()
                        val resolvedName = if (!isPub) {
                            trustedById[pid]?.name?.takeIf { it.isNotBlank() } ?: remoteName
                        } else {
                            remoteName
                        }
                        add(
                            ConnectedClientInfo(
                                peerId = pid,
                                displayName = resolvedName,
                                countryCode = o.optString("country", "ZZ").ifBlank { "ZZ" },
                                isPublic = isPub,
                                connectedAtSec = o.optLong("connected_at", 0L),
                                bytes = o.optLong("bytes", 0L),
                            )
                        )
                    }
                }
                _seedState.update { cur ->
                    cur.copy(
                        connectedFriends = parsed.size,
                        connectedClients = parsed,
                    )
                }
                if (parsed.isNotEmpty()) {
                    val todayIso = java.time.LocalDate.now().toString()
                    val ids = parsed.map { it.peerId }
                    scope.launch { prefs.recordDailyHelpedPeers(todayIso, ids) }
                }
            }
        }

        override fun onThanksReceived(
            totalThanks: Long,
            delta: Long,
            fromName: String,
            fromCountry: String,
            ts: Long,
        ) {
            scope.launch {
                prefs.updateThanksCount(totalThanks)
                val tsSec = if (ts > 0L) ts else System.currentTimeMillis() / 1000L
                prefs.recordThanksEvents(
                    listOf(
                        ThanksRecord(
                            fromName = fromName.trim(),
                            fromCountry = fromCountry.ifBlank { "ZZ" },
                            tsSec = tsSec,
                        )
                    )
                )
            }
            _seedState.update { cur ->
                cur.copy(
                    thanksCount = maxOf(cur.thanksCount, totalThanks),
                    recentThankDelta = delta,
                )
            }
            _feedback.tryEmit(EngineFeedback.ThanksReceived(totalThanks))
        }

        override fun onFriendAdded(peerJSON: String, usedToken: String) {
            runCatching {
                val o = JSONObject(peerJSON)
                val peer = TrustedPeer(
                    peerId = o.getString("peer_id"),
                    ikPubB64 = o.getString("ik_pub"),
                    ekPubB64 = o.getString("ek_pub"),
                    ekValidUntil = o.optLong("ek_valid_until"),
                    ekSigB64 = o.optString("ek_sig"),
                    name = o.optString("name", "Friend").ifBlank { "Friend" },
                )
                scope.launch {
                    prefs.addTrustedPeer(peer)
                    if (usedToken.isNotBlank()) {
                        prefs.consumeFriendInviteToken(usedToken)
                    }
                    _feedback.tryEmit(EngineFeedback.FriendMutualAdded(peer.name))
                }
            }.onFailure { err ->
                Log.w(TAG, "onFriendAdded parse failed: ${err.message}")
            }
        }

        override fun onFriendPaired(peerID: String) {
            scope.launch {
                val name = latestSettings.trustedPeers.firstOrNull { it.peerId == peerID }?.name
                prefs.clearPendingPair(peerID)
                if (!name.isNullOrBlank()) {
                    _feedback.tryEmit(EngineFeedback.FriendPaired(name))
                }
            }
        }
    }

    fun initialize() {
        scope.launch {
            val id = prefs.getOrCreateIdentity()
            _identity.value = id
            refreshInitialNetworkSnapshot()
            ensureCoreStarted(id, prefs.settings.first())

            // React to settings & trust-circle updates.
            launch {
                prefs.settings.collect { snap ->
                    latestSettings = snap
                    _seedState.update { cur ->
                        cur.copy(
                            enabled = snap.seedEnabled,
                            lifetimeSeededBytes = maxOf(cur.lifetimeSeededBytes, snap.lifetimeSeededBytes),
                            thanksCount = maxOf(cur.thanksCount, snap.lifetimeThanks),
                        )
                    }
                    if (_selectedPeerId.value == null && snap.selectedPeerId.isNotBlank()) {
                        _selectedPeerId.value = snap.selectedPeerId
                    }

                    val coordChanged = snap.coordinatorUrl != lastCoordUrl ||
                        (snap.coordinatorInvite.isNotBlank() && snap.coordinatorInvite != lastCoordInvite)
                    if (coordChanged) {
                        restartGoCore(id, snap)
                    } else {
                        syncTrustedPeersToCore(snap)
                        if (snap.deviceName != lastDeviceName) {
                            lastDeviceName = snap.deviceName
                            goCore?.setDisplayName(snap.deviceName)
                        }
                        syncExitPolicyToCore()
                    }
                    rebuildPeersList()
                }
            }

            // Periodic quality stats refresh every 20s while connected to Coordinator.
            launch {
                while (isActive) {
                    delay(20_000L)
                    if (_coordLinkState.value == CoordLinkState.ONLINE) {
                        goCore?.requestPeerStats()
                        refreshNatFromSnapshot()
                    }
                }
            }
        }
    }

    private fun ensureCoreStarted(id: PeerIdentity, snap: AppSettingsSnapshot) {
        val started = synchronized(coreLock) {
            if (goCore != null) return
            startCoreLocked(id, snap)
        }
        if (started) {
            syncExitPolicyToCore()
        }
    }

    private fun restartGoCore(id: PeerIdentity, snap: AppSettingsSnapshot) {
        val started = synchronized(coreLock) {
            runCatching { goCore?.stop() }
            goCore = null
            clearAppliedCoreCacheLocked()
            syncedTrustedIds.clear()
            syncedRevokedIds.clear()
            lastVpnRx = 0L
            lastVpnTx = 0L
            lastSeededRxBytes = 0L
            lastSeededTxBytes = 0L
            startCoreLocked(id, snap)
        }
        if (started) {
            syncExitPolicyToCore()
        }
    }

    private fun clearAppliedCoreCacheLocked() {
        lastAppliedExitPolicy = null
        lastAppliedPublicExit = null
        lastAppliedNetwork = null
        lastAppliedSubnets = null
        lastAppliedBattery = null
        lastAppliedForeignVpn = null
    }

    private fun refreshInitialNetworkSnapshot() {
        runCatching {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            val activeNet = cm.activeNetwork ?: return
            val caps = cm.getNetworkCapabilities(activeNet)
            val lp = cm.getLinkProperties(activeNet)
            val hasVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            val ownVpnActive = isOwnVpnTunOpen || _clientState.value.status != VpnStatus.DISCONNECTED
            hasForeignVpn = hasVpn && !ownVpnActive
            isWifiConnected = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
            val dnsIp = lp?.dnsServers?.firstOrNull { it is Inet4Address }?.hostAddress
            if (!dnsIp.isNullOrBlank()) {
                activeDnsServer = "$dnsIp:53"
            }
            activeLocalSubnets = extractLocalSubnetsCsv(lp)
        }
    }

    private fun extractLocalSubnetsCsv(lp: android.net.LinkProperties?): String {
        if (lp == null) return ""
        return lp.linkAddresses.mapNotNull { la ->
            val rawHost = la.address?.hostAddress?.substringBefore('%') ?: return@mapNotNull null
            if (rawHost.isBlank() || la.prefixLength <= 0) return@mapNotNull null
            "$rawHost/${la.prefixLength}"
        }.distinct().joinToString(",")
    }

    private fun startCoreLocked(id: PeerIdentity, snap: AppSettingsSnapshot): Boolean {
        lastCoordUrl = snap.coordinatorUrl
        lastCoordInvite = snap.coordinatorInvite
        lastDeviceName = snap.deviceName
        clearAppliedCoreCacheLocked()
        _coordLinkState.value = CoordLinkState.CONNECTING
        return runCatching {
            val core = Mobile.newCore(
                TelepatCrypto.encodeB64(id.ikPriv),
                TelepatCrypto.encodeB64(id.ekPriv),
                id.ekValidUntil,
                coreCallbacks,
            )
            goCore = core
            syncTrustedPeersToCoreLocked(core, snap)
            val todayIso = java.time.LocalDate.now().toString()
            val todayUsedBytes = snap.dailyShareHistory[todayIso]?.bytes ?: 0L
            if (todayUsedBytes > 0L) {
                runCatching { core.setDailyUsedBytes(todayUsedBytes) }
            }
            for (inv in snap.activeFriendInvites) {
                runCatching { core.registerFriendInvite(inv.token, inv.expiresAtSec) }
            }
            for ((pid, tok) in snap.pendingPairTokens) {
                runCatching { core.sendFriendAccept(pid, tok) }
            }
            core.setDisplayName(snap.deviceName)
            core.setPublicExit(snap.limits.publicExit)
            lastAppliedPublicExit = snap.limits.publicExit
            val foreignNow = hasForeignVpn
            core.setForeignVpn(foreignNow)
            lastAppliedForeignVpn = foreignNow
            val wifiNow = isWifiConnected
            val dnsNow = activeDnsServer
            core.updateNetwork(if (wifiNow) "wifi" else "cellular", dnsNow)
            lastAppliedNetwork = AppliedNetworkState(wifiNow, dnsNow)
            val subnetsNow = activeLocalSubnets
            if (subnetsNow.isNotBlank()) {
                runCatching { core.setLocalSubnets(subnetsNow) }
                lastAppliedSubnets = subnetsNow
            }
            val batNow = batteryPct
            val chgNow = isCharging
            core.updateBattery(batNow.toLong(), chgNow)
            lastAppliedBattery = AppliedBatteryState(batNow, chgNow)
            core.start(snap.coordinatorUrl, snap.coordinatorInvite)
            true
        }.onFailure { err ->
            Log.e(TAG, "Failed to initialize Go Core: ${err.message}", err)
            _coordLinkState.value = CoordLinkState.OFFLINE
            _feedback.tryEmit(EngineFeedback.CoordinatorError("core_init", err.message ?: "Core error"))
        }.getOrDefault(false)
    }

    private fun syncTrustedPeersToCore(snap: AppSettingsSnapshot) {
        synchronized(coreLock) {
            val core = goCore ?: return
            syncTrustedPeersToCoreLocked(core, snap)
        }
    }

    private fun syncTrustedPeersToCoreLocked(core: TelepatCore, snap: AppSettingsSnapshot) {
        val currentIds = snap.trustedPeers.map { it.peerId }.toSet()
        for (removed in syncedTrustedIds - currentIds) {
            core.revokePeer(removed)
            syncedRevokedIds.add(removed)
        }
        for (revokedId in snap.revokedPeerIds) {
            if (revokedId !in currentIds && revokedId !in syncedRevokedIds) {
                runCatching { core.blockRevokedPeer(revokedId) }
                syncedRevokedIds.add(revokedId)
            }
        }
        for (tp in snap.trustedPeers) {
            syncedRevokedIds.remove(tp.peerId)
            val json = JSONObject().apply {
                put("peer_id", tp.peerId)
                put("ik_pub", tp.ikPubB64)
                put("ek_pub", tp.ekPubB64)
                put("ek_valid_until", tp.ekValidUntil)
                put("ek_sig", tp.ekSigB64)
                put("name", tp.name)
                put("can_use_as_exit", true)
                put("can_connect_as_client", true)
                put("max_streams", 256)
                put("revoked", false)
            }.toString()
            runCatching { core.upsertTrustedPeer(json) }
        }
        syncedTrustedIds.clear()
        syncedTrustedIds.addAll(currentIds)
    }

    // --- Client VPN control (called by TelepatVpnService) ---

    fun enableClientVpn(detachedTunFd: Int, targetPeerId: String?, countryHint: String?): Boolean {
        val core = goCore
        val target = resolveConnectablePeer(targetPeerId)
        if (core == null || target == null) {
            closeDetachedFdQuietly(detachedTunFd)
            return false
        }
        manualTargetPeerId = target.peerId
        return runCatching {
            core.enableClientVpn(
                detachedTunFd.toLong(),
                target.peerId,
                countryHint?.takeIf { it.isNotBlank() } ?: target.countryCode,
            )
            true
        }.onFailure {
            Log.e(TAG, "enableClientVpn failed: ${it.message}", it)
        }.getOrDefault(false)
    }

    private fun closeDetachedFdQuietly(fd: Int) {
        if (fd < 0) return
        runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
    }

    fun switchClientPeer(targetPeerId: String, countryHint: String = ""): Boolean {
        val target = resolveConnectablePeer(targetPeerId) ?: return false
        val core = goCore ?: return false
        val accepted = runCatching {
            core.switchPeer(target.peerId, countryHint.ifBlank { target.countryCode })
        }.getOrDefault(false)
        if (!accepted) return false
        manualTargetPeerId = target.peerId
        _clientState.update { it.copy(activePeer = target) }
        return true
    }

    fun disableClientVpn() {
        manualTargetPeerId = null
        runCatching { goCore?.disableClientVpn() }
        _clientState.update {
            it.copy(
                status = VpnStatus.DISCONNECTED,
                rxSpeedBps = 0L,
                txSpeedBps = 0L,
                standbyPeerName = null,
            )
        }
    }

    fun disableClientVpnAsync() {
        manualTargetPeerId = null
        _clientState.update {
            it.copy(
                status = VpnStatus.DISCONNECTED,
                rxSpeedBps = 0L,
                txSpeedBps = 0L,
                standbyPeerName = null,
            )
        }
        scope.launch {
            runCatching { goCore?.disableClientVpn() }
        }
    }

    // --- Seeder / Exit control (called by TelepatSeedService) ---

    private fun pushExitPolicyToCore() {
        scope.launch {
            synchronized(coreLock) {
                val core = goCore ?: return@synchronized
                val curSeed = _seedState.value
                val desiredEnabled = curSeed.enabled && curSeed.active
                val limits = latestSettings.limits
                val rate = if (limits.speedLimitMbps <= 0) 100 else limits.speedLimitMbps
                val targetPolicy = AppliedExitPolicy(
                    enabled = desiredEnabled,
                    rateMbps = rate,
                    dailyLimitMb = limits.dailyVolumeLimitMb,
                    maxClients = limits.maxClients,
                )
                val targetPublic = limits.publicExit
                val publicChanged = lastAppliedPublicExit != targetPublic
                val policyChanged = lastAppliedExitPolicy != targetPolicy
                if (!publicChanged && !policyChanged) return@synchronized
                val drainReason = pendingDrainReason
                runCatching {
                    if (publicChanged) {
                        core.setPublicExit(targetPublic)
                        lastAppliedPublicExit = targetPublic
                    }
                    if (policyChanged) {
                        core.setExitPolicy(
                            targetPolicy.enabled,
                            targetPolicy.rateMbps.toLong(),
                            targetPolicy.dailyLimitMb,
                            targetPolicy.maxClients.toLong(),
                            drainReason.toLong(),
                        )
                        lastAppliedExitPolicy = targetPolicy
                    }
                }
            }
        }
    }

    fun isPublicExitEnabled(): Boolean = latestSettings.limits.publicExit

    fun syncExitPolicyToCore() {
        val seed = _seedState.value
        val ownVpnActive = isOwnVpnTunOpen || _clientState.value.status != VpnStatus.DISCONNECTED
        val foreignVpnNow = hasForeignVpn && !ownVpnActive
        if (!seed.enabled) {
            if (seed.overForeignVpn || seed.batteryPct != batteryPct) {
                _seedState.update { it.copy(overForeignVpn = false, batteryPct = batteryPct) }
            }
            pendingDrainReason = 0x10
            pushExitPolicyToCore()
            return
        }
        val pause = evaluateSeedPauseReason()
        val shouldBeActive = pause == null
        val drainCode = SeedPolicy.drainCodeForPause(pause)
        val overVpn = shouldBeActive && foreignVpnNow
        if (seed.active != shouldBeActive ||
            seed.pauseReason != pause ||
            seed.overForeignVpn != overVpn ||
            seed.batteryPct != batteryPct
        ) {
            _seedState.update { cur ->
                if (!cur.enabled) cur
                else cur.copy(
                    active = shouldBeActive,
                    pauseReason = pause,
                    overForeignVpn = overVpn,
                    batteryPct = batteryPct,
                    connectedFriends = if (shouldBeActive) cur.connectedFriends else 0,
                    connectedClients = if (shouldBeActive) cur.connectedClients else emptyList(),
                    currentSpeedBps = if (shouldBeActive) cur.currentSpeedBps else 0L,
                    rxSpeedBps = if (shouldBeActive) cur.rxSpeedBps else 0L,
                    txSpeedBps = if (shouldBeActive) cur.txSpeedBps else 0L,
                )
            }
        }
        pendingDrainReason = drainCode
        pushExitPolicyToCore()
    }

    fun updateNetwork(isWifi: Boolean, dnsServer: String? = null, localSubnets: String? = null) {
        val nextDns = dnsServer?.takeIf { it.isNotBlank() } ?: activeDnsServer
        val nextSubnets = localSubnets ?: activeLocalSubnets
        val wifiChanged = isWifiConnected != isWifi
        isWifiConnected = isWifi
        activeDnsServer = nextDns
        activeLocalSubnets = nextSubnets
        scope.launch {
            synchronized(coreLock) {
                val core = goCore ?: return@synchronized
                val target = AppliedNetworkState(isWifiConnected, activeDnsServer)
                if (lastAppliedNetwork != target) {
                    runCatching {
                        core.updateNetwork(if (target.isWifi) "wifi" else "cellular", target.dnsServer)
                        lastAppliedNetwork = target
                    }
                }
                if (lastAppliedSubnets != activeLocalSubnets) {
                    runCatching {
                        core.setLocalSubnets(activeLocalSubnets)
                        lastAppliedSubnets = activeLocalSubnets
                    }
                }
            }
        }
        if (wifiChanged) {
            syncExitPolicyToCore()
        }
    }

    fun notifyUnderlyingNetworkChanged() {
        scope.launch {
            synchronized(coreLock) {
                runCatching { goCore?.notifyRouteChanged() }
            }
        }
    }

    fun updateForeignVpn(hasVpnTransport: Boolean, routeSwitched: Boolean = false) {
        val ownVpnActive = isOwnVpnTunOpen || _clientState.value.status != VpnStatus.DISCONNECTED
        val effectiveForeign = hasVpnTransport && !ownVpnActive
        val changed = hasForeignVpn != effectiveForeign
        hasForeignVpn = effectiveForeign
        if (changed) {
            syncExitPolicyToCore()
        }
        // When the outbound route changes (third-party VPN toggled/reconnected or Wi-Fi <-> cellular)
        // and seeding is not paused for foreign VPN, update foreign-VPN flag then rebind UDP +
        // reconnect Coordinator + re-probe STUN in strict order.
        val allowRefresh = !ownVpnActive && (!effectiveForeign || !latestSettings.limits.pauseOnForeignVpn)
        val shouldNotify = (changed || routeSwitched) && allowRefresh
        scope.launch {
            synchronized(coreLock) {
                val core = goCore ?: return@synchronized
                if (lastAppliedForeignVpn != effectiveForeign) {
                    runCatching {
                        core.setForeignVpn(effectiveForeign)
                        lastAppliedForeignVpn = effectiveForeign
                    }
                }
                if (shouldNotify) {
                    runCatching { core.notifyRouteChanged() }
                }
            }
        }
    }

    fun updateBattery(pct: Int, charging: Boolean) {
        val changed = batteryPct != pct || isCharging != charging
        batteryPct = pct
        isCharging = charging
        scope.launch {
            synchronized(coreLock) {
                val core = goCore ?: return@synchronized
                val target = AppliedBatteryState(batteryPct, isCharging)
                if (lastAppliedBattery == target) return@synchronized
                runCatching {
                    core.updateBattery(target.pct.toLong(), target.charging)
                    lastAppliedBattery = target
                }
            }
        }
        if (changed) {
            syncExitPolicyToCore()
        }
    }

    // --- Mutual Friend Invites (One-link two-way trust) ---

    suspend fun createFriendInviteUri(): String? {
        val id = _identity.value ?: prefs.getOrCreateIdentity().also { _identity.value = it }
        val snap = prefs.settings.first()
        val token = TelepatCrypto.generateFriendInviteToken()
        val expiresAtSec = (System.currentTimeMillis() / 1000L) + 7L * 86_400L
        prefs.addFriendInviteToken(token, expiresAtSec)
        synchronized(coreLock) {
            runCatching { goCore?.registerFriendInvite(token, expiresAtSec) }
        }
        return TelepatCrypto.buildPeerInviteUri(id, snap.deviceName, token)
    }

    suspend fun importFriendInviteUri(raw: String): ImportFriendResult {
        val parsed = TelepatCrypto.parsePeerInviteUri(raw) ?: return ImportFriendResult.InvalidUri
        val selfId = _identity.value?.peerId ?: prefs.getOrCreateIdentity().peerId
        if (parsed.peerId == selfId) return ImportFriendResult.SelfInvite

        val trusted = TrustedPeer(
            peerId = parsed.peerId,
            ikPubB64 = parsed.ikPubB64,
            ekPubB64 = parsed.ekPubB64,
            ekValidUntil = parsed.ekValidUntil,
            ekSigB64 = parsed.ekSigB64,
            name = parsed.name,
        )
        prefs.addTrustedPeer(trusted)

        // Ensure Go Core TrustStore has the peer immediately before sending friend_accept.
        synchronized(coreLock) {
            goCore?.let { core ->
                val json = JSONObject().apply {
                    put("peer_id", trusted.peerId)
                    put("ik_pub", trusted.ikPubB64)
                    put("ek_pub", trusted.ekPubB64)
                    put("ek_valid_until", trusted.ekValidUntil)
                    put("ek_sig", trusted.ekSigB64)
                    put("name", trusted.name)
                    put("can_use_as_exit", true)
                    put("can_connect_as_client", true)
                    put("max_streams", 256)
                    put("revoked", false)
                }.toString()
                runCatching { core.upsertTrustedPeer(json) }
                syncedTrustedIds.add(trusted.peerId)
            }
        }

        val hasToken = parsed.inviteToken.length >= 16
        if (hasToken) {
            prefs.setPendingPair(parsed.peerId, parsed.inviteToken)
            synchronized(coreLock) {
                runCatching { goCore?.sendFriendAccept(parsed.peerId, parsed.inviteToken) }
            }
        }
        return ImportFriendResult.Added(
            name = parsed.name,
            peerId = parsed.peerId,
            isMutual = hasToken,
        )
    }

    // --- UI & Peer Selection Helpers ---

    fun selectPeer(peerId: String) {
        _selectedPeerId.value = peerId
        scope.launch { prefs.setSelectedPeer(peerId) }
    }

    fun canConnectPeer(peerId: String?): Boolean =
        !peerId.isNullOrBlank() && _peers.value.any { it.peerId == peerId && it.isConnectable }

    fun resolveConnectablePeer(explicitPeerId: String? = null): PeerNode? =
        PeerConnectionPolicy.resolveConnectableTarget(
            peers = _peers.value,
            explicitPeerId = explicitPeerId,
            selectedPeerId = _selectedPeerId.value,
        )

    fun sendThanksToActivePeer(): Boolean {
        val id = _identity.value ?: return false
        val peer = _clientState.value.activePeer ?: resolveConnectablePeer() ?: return false
        if (peer.peerId == id.peerId) return false
        val core = goCore ?: return false

        val now = System.currentTimeMillis()
        val cur = _clientState.value
        if (cur.lastThankedPeerId == peer.peerId && now - cur.lastThankedAtMs < 5 * 60_000L) {
            _feedback.tryEmit(EngineFeedback.ThanksCooldown("Please wait before thanking again"))
            return false
        }

        scope.launch {
            runCatching {
                core.sendThanks(peer.peerId)
                _clientState.update {
                    it.copy(lastThankedPeerId = peer.peerId, lastThankedAtMs = now)
                }
                _feedback.tryEmit(EngineFeedback.ThanksSent(peer.name))
                delay(400L)
                core.requestPeerStats()
            }.onFailure { err ->
                Log.w(TAG, "sendThanks failed: ${err.message}")
            }
        }
        return true
    }

    fun updateClientConnection(transform: (ClientConnectionState) -> ClientConnectionState) {
        _clientState.update(transform)
    }

    fun updateSeedState(transform: (SeedState) -> SeedState) {
        _seedState.update(transform)
        syncExitPolicyToCore()
    }

    fun evaluateSeedPauseReason(): String? {
        val ownVpnActive = isOwnVpnTunOpen || _clientState.value.status != VpnStatus.DISCONNECTED
        val todayIso = java.time.LocalDate.now().toString()
        val persistedTodayBytes = (latestSettings.dailyShareHistory[todayIso]?.bytes ?: 0L) + pendingDailyBytes
        val effectiveTodayBytes = maxOf(_seedState.value.sessionSeededBytes, persistedTodayBytes)
        return SeedPolicy.evaluatePauseReason(
            limits = latestSettings.limits,
            env = SeedEnvironment(
                isWifiConnected = isWifiConnected,
                isCharging = isCharging,
                batteryPct = batteryPct,
                hasForeignVpn = hasForeignVpn,
                isOwnVpnActive = ownVpnActive,
                sessionSeededBytes = effectiveTodayBytes,
            ),
        )
    }

    fun forceReconnectCoordinator() {
        val id = _identity.value ?: return
        scope.launch {
            val snap = prefs.settings.first()
            restartGoCore(id, snap)
        }
    }

    private fun refreshNatFromSnapshot() {
        val raw = goCore?.getSnapshotJSON() ?: return
        runCatching {
            val nat = JSONObject(raw).optString("nat_type", "")
            if (nat.isNotBlank() && nat != "unknown") {
                _natType.value = nat
            }
        }
    }

    private fun parsePresenceJson(o: JSONObject): RemotePeerPresence = RemotePeerPresence(
        peerId = o.getString("peer_id"),
        displayName = o.optString("display_name", "").trim(),
        observedCountry = o.optString("observed_country", "ZZ"),
        exitReady = o.optBoolean("exit_ready", false),
        natType = o.optString("nat_type", "unknown"),
        netKind = o.optString("net_kind", "unknown"),
        hasIpv6 = o.optBoolean("has_ipv6", false),
        charging = o.optBoolean("charging", false),
        loadPct = o.optInt("load_pct", 0),
        activeClients = o.optInt("active_clients", 0),
        maxClients = o.optInt("max_clients", 3),
        seq = 0L,
        expiresAt = 0L,
    )

    private fun rebuildPeersList() {
        val selfId = _identity.value?.peerId
        val trusted = latestSettings.trustedPeers
        val trustedIds = trusted.map { it.peerId }.toSet()
        val presCopy = synchronized(remotePresence) { remotePresence.toMap() }
        val pubCopy = synchronized(publicPresence) { publicPresence.toMap() }
        val statsCopy = synchronized(remoteStats) { remoteStats.toMap() }

        val trustedNodes = trusted.map { tp ->
            val p = presCopy[tp.peerId]
            val st = statsCopy[tp.peerId] ?: PeerStats(peerId = tp.peerId)
            PeerNode(
                peerId = tp.peerId,
                name = tp.name,
                countryCode = p?.observedCountry ?: "ZZ",
                natType = p?.natType ?: "unknown",
                netKind = p?.netKind ?: "unknown",
                hasIpv6 = p?.hasIpv6 ?: false,
                charging = p?.charging ?: false,
                exitReady = p?.exitReady ?: false,
                loadPct = p?.loadPct ?: 0,
                activeClients = p?.activeClients ?: 0,
                maxClients = p?.maxClients ?: 3,
                online = p != null,
                stats = st,
                isPublic = false,
            )
        }.sortedWith(
            compareByDescending<PeerNode> { it.online && it.exitReady }
                .thenByDescending { it.qualityPct }
                .thenBy { it.name }
        )

        val publicNodes = pubCopy.values
            .filter { p -> p.peerId != selfId && p.peerId !in trustedIds && p.exitReady }
            .map { p ->
                val st = statsCopy[p.peerId] ?: PeerStats(peerId = p.peerId)
                val countryName = CountryDirectory.nameFor(p.observedCountry)
                val shortId = p.peerId.take(4)
                val label = p.displayName.ifBlank { "$countryName #$shortId" }
                PeerNode(
                    peerId = p.peerId,
                    name = label,
                    countryCode = p.observedCountry,
                    natType = p.natType,
                    netKind = p.netKind,
                    hasIpv6 = p.hasIpv6,
                    charging = p.charging,
                    exitReady = p.exitReady,
                    loadPct = p.loadPct,
                    activeClients = p.activeClients,
                    maxClients = p.maxClients,
                    online = true,
                    stats = st,
                    isPublic = true,
                )
            }.sortedWith(
                compareByDescending<PeerNode> { it.qualityPct }
                    .thenBy { it.loadPct }
                    .thenBy { it.name }
            )

        // Trusted Circle always comes first, followed by Open community nodes.
        val nodes = trustedNodes + publicNodes
        _peers.value = nodes
        val curActiveId = _clientState.value.activePeer?.peerId
        if (curActiveId != null) {
            nodes.firstOrNull { it.peerId == curActiveId }?.let { updated ->
                _clientState.update { it.copy(activePeer = updated) }
            }
        }
        val connectable = nodes.filter { it.isConnectable }
        val curSelected = _selectedPeerId.value
        val selectedStillConnectable = curSelected != null && connectable.any { it.peerId == curSelected }
        val selectedIsActiveSession = curSelected != null &&
            _clientState.value.status != VpnStatus.DISCONNECTED &&
            curSelected == curActiveId
        if (!selectedStillConnectable && !selectedIsActiveSession) {
            val activeConnectable = curActiveId?.takeIf { id -> connectable.any { it.peerId == id } }
            val ownCountry = _observedCountry.value
            val bestForeign = if (ownCountry.isNotBlank() && ownCountry != "ZZ") {
                connectable.firstOrNull { !it.countryCode.equals(ownCountry, ignoreCase = true) }
            } else null
            _selectedPeerId.value = activeConnectable
                ?: bestForeign?.peerId
                ?: connectable.firstOrNull()?.peerId
        }
    }

    private fun appendLocalSeedBar(
        existing: List<StatsBar>,
        nowSec: Long,
        deltaBytes: Long,
        speedBps: Long,
    ): List<StatsBar> {
        val bucketSec = 300L
        val curTs = (nowSec / bucketSec) * bucketSec
        val startTs = curTs - 11L * bucketSec
        val byTs = existing.associateBy { it.ts }.toMutableMap()
        val prev = byTs[curTs]
        val kbps = (speedBps * 8L) / 1000L
        val quality = when {
            !_seedState.value.active -> 0
            kbps >= 15_000L -> 98
            kbps >= 5_000L -> 90
            kbps > 0L -> 82
            else -> 70
        }
        byTs[curTs] = StatsBar(
            ts = curTs,
            qualityPct = maxOf(prev?.qualityPct ?: 0, quality),
            speedKbps = maxOf(prev?.speedKbps ?: 0L, kbps),
            bytes = (prev?.bytes ?: 0L) + deltaBytes.coerceAtLeast(0L),
            rttMs = prev?.rttMs ?: 28,
            onlinePct = 100,
            samples = (prev?.samples ?: 0) + 1,
        )
        return (0 until 12).map { i ->
            val ts = startTs + i * bucketSec
            byTs[ts] ?: StatsBar(ts = ts, qualityPct = 0, speedKbps = 0, bytes = 0, rttMs = 0, onlinePct = 0, samples = 0)
        }
    }
}
