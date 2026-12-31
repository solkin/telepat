package app.telepat.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.util.Log
import androidx.core.content.ContextCompat
import app.telepat.R
import app.telepat.TelepatApplication
import app.telepat.data.PeerNode
import app.telepat.data.VpnStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.Inet4Address

/**
 * Telepat Client VPN Service (RFC-0001 §8), backed by native Go Core (gVisor netstack + mTLS 1.3 QUIC):
 *  - Persistent TUN with addDisallowedApplication(packageName) for loop-free Dual-Mode (INV-5)
 *  - Detached tunFd owned by Go Core gVisor netstack (MTU 1280, virtual Geo-DNS 10.77.0.2, ICMPv6 fast-fail)
 *  - Seamless peer switching & Primary -> Hot Standby failover WITHOUT tearing down tun0 (INV-4)
 *  - registerDefaultNetworkCallback + setUnderlyingNetworks on Wi-Fi <-> LTE transitions
 *  - Screen-off notification suppression for battery efficiency
 */
class TelepatVpnService : VpnService() {

    companion object {
        const val ACTION_START = "app.telepat.VPN_START"
        const val ACTION_STOP = "app.telepat.VPN_STOP"
        const val ACTION_SWITCH_PEER = "app.telepat.VPN_SWITCH_PEER"
        const val EXTRA_PEER_ID = "peer_id"

        private const val TAG = "TelepatVPN"
        private const val CHANNEL_ID = "telepat_vpn_live"
        private const val NOTIFICATION_ID = 101
        private const val NOTIF_UPDATE_INTERVAL_MS = 2_000L
        private const val TUN_MTU = 1280
        private const val IPV4_CLIENT_ADDR = "10.77.0.1"
        private const val IPV4_DNS_ADDR = "10.77.0.2"
        private const val IPV6_CLIENT_ADDR = "fd77::1"
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val engine by lazy { (application as TelepatApplication).engine }
    private val connectivity by lazy { getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager }

    private val networkAvailable = MutableStateFlow(true)
    private val screenOn = MutableStateFlow(true)
    private val notificationLock = Any()

    @Volatile
    private var activeNetwork: Network? = null
    @Volatile
    private var lastPhysicalNetwork: Network? = null
    @Volatile
    private var hadNetworkLost: Boolean = false
    @Volatile
    private var targetPeerId: String? = null
    @Volatile
    private var tunEstablished: Boolean = false
    private var networkCallbackRegistered = false
    private var screenReceiverRegistered = false
    private var notificationBuilder: Notification.Builder? = null

    private val sessionRunner: VpnSessionRunner by lazy {
        VpnSessionRunner(
            scope = scope,
            networkAvailable = networkAvailable,
            connectAndRun = ::runVpnSession,
            isConnected = { engine.clientState.value.status == VpnStatus.CONNECTED },
            onStatusConnecting = { id ->
                if (sessionRunner.isCurrentSession(id)) {
                    engine.updateClientConnection { it.copy(status = VpnStatus.CONNECTING) }
                    updateNotificationForSession(id, getString(R.string.notif_connecting))
                }
            },
            onConnectError = { id, err ->
                Log.w(TAG, "VPN session error: ${err.message}")
                if (sessionRunner.isCurrentSession(id)) {
                    engine.updateClientConnection { it.copy(status = VpnStatus.FAILOVER) }
                    updateNotificationForSession(id, getString(R.string.notif_failover))
                }
            },
        )
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val caps = connectivity.getNetworkCapabilities(network)
            if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) return
            val prev = lastPhysicalNetwork
            val switched = (prev != null && prev != network) || hadNetworkLost
            lastPhysicalNetwork = network
            hadNetworkLost = false
            activeNetwork = network
            setUnderlyingNetworks(arrayOf(network))
            networkAvailable.value = true
            notifyCoreNetwork(network, caps)
            if (switched && tunEstablished) {
                engine.notifyUnderlyingNetworkChanged()
            }
        }

        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            if (network == activeNetwork) {
                setUnderlyingNetworks(arrayOf(network))
                notifyCoreNetwork(network, capabilities)
            }
        }

        override fun onLost(network: Network) {
            if (network != activeNetwork) return
            activeNetwork = null
            hadNetworkLost = true
            setUnderlyingNetworks(null)
            networkAvailable.value = false
        }
    }

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_ON -> screenOn.value = true
                Intent.ACTION_SCREEN_OFF -> screenOn.value = false
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        registerNetworkCallback()
        registerScreenReceiver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_SWITCH_PEER -> {
                val newPeerId = intent.getStringExtra(EXTRA_PEER_ID)
                val target = engine.resolveConnectablePeer(newPeerId)
                if (target == null) {
                    Log.i(TAG, "Ignoring switch to offline/unavailable peer: $newPeerId")
                    return if (tunEstablished) START_STICKY else START_NOT_STICKY
                }
                targetPeerId = target.peerId
                if (tunEstablished) {
                    // RFC-0001 INV-4: Switch peer seamlessly WITHOUT tearing down tun0!
                    scope.launch {
                        engine.switchClientPeer(target.peerId, target.countryCode)
                    }
                } else {
                    startVpn()
                }
                return START_STICKY
            }
            else -> {
                val explicitId = intent?.getStringExtra(EXTRA_PEER_ID)
                val target = engine.resolveConnectablePeer(explicitId)
                if (target == null) {
                    Log.i(TAG, "Refusing VPN start: target peer is offline ($explicitId)")
                    if (!tunEstablished) {
                        abortForegroundStartSafely()
                    }
                    return if (tunEstablished) START_STICKY else START_NOT_STICKY
                }
                targetPeerId = target.peerId
                startVpn()
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        stopVpn()
    }

    override fun onDestroy() {
        stopVpn()
        unregisterNetworkCallback()
        unregisterScreenReceiver()
        scope.cancel()
        super.onDestroy()
    }

    private fun startVpn() {
        val peer = resolveTargetPeer()
        if (peer == null) {
            Log.i(TAG, "Aborting startVpn: no connectable peer available")
            stopVpn()
            return
        }
        sessionRunner.start { id ->
            engine.updateClientConnection {
                it.copy(
                    status = VpnStatus.CONNECTING,
                    activePeer = peer,
                    sessionRxBytes = 0L,
                    sessionTxBytes = 0L,
                    rxSpeedBps = 0L,
                    txSpeedBps = 0L,
                    connectedSinceMs = System.currentTimeMillis(),
                )
            }
            showForegroundForSession(id, getString(R.string.notif_connecting))
        }
    }

    private fun abortForegroundStartSafely() {
        // Satisfy Android's startForegroundService() contract before stopping so
        // rapid offline races never trigger ForegroundServiceDidNotStartInTimeException.
        synchronized(notificationLock) {
            val notif = getOrCreateBuilder().setContentText(getString(R.string.peer_offline_cannot_connect)).build()
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startForeground(NOTIFICATION_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
                } else {
                    startForeground(NOTIFICATION_ID, notif)
                }
                stopForeground(STOP_FOREGROUND_REMOVE)
            }
        }
        stopSelf()
    }

    private fun stopVpn() {
        sessionRunner.stop { invalidate ->
            synchronized(notificationLock) {
                invalidate()
                stopForeground(STOP_FOREGROUND_REMOVE)
            }
        }
        tunEstablished = false
        engine.disableClientVpnAsync()
        stopSelf()
    }

    private fun resolveTargetPeer(): PeerNode? =
        engine.resolveConnectablePeer(targetPeerId)

    private suspend fun runVpnSession(id: Long) {
        val peer = resolveTargetPeer()
        if (peer == null) {
            Log.i(TAG, "Stopping VPN session: target peer went offline before TUN attach")
            stopVpn()
            return
        }
        engine.isOwnVpnTunOpen = true
        try {
            val pfd = establishTun()
            // Hand detached tunFd ownership directly to Go Core's gVisor netstack!
            val detachedFd = pfd.detachFd()
            if (!engine.enableClientVpn(detachedFd, peer.peerId, peer.countryCode)) {
                // If peer went offline right as TUN was established, stop cleanly instead of spinning fail-closed.
                if (!engine.canConnectPeer(peer.peerId)) {
                    stopVpn()
                    return
                }
                throw IllegalStateException("Go Core failed to attach TUN fd")
            }
            tunEstablished = true
            if (!sessionRunner.isCurrentSession(id)) return
            coroutineScope {
                launch { updateShadeLoop(id) }
                awaitCancellation()
            }
        } finally {
            tunEstablished = false
            engine.disableClientVpn()
            engine.isOwnVpnTunOpen = false
        }
    }

    private fun establishTun() = Builder()
        .setSession("Telepat")
        .setBlocking(false)
        .setMtu(TUN_MTU)
        .addAddress(IPV4_CLIENT_ADDR, 30)
        .addRoute("0.0.0.0", 0)
        .addAddress(IPV6_CLIENT_ADDR, 128)
        .addRoute("::", 0)
        .addDnsServer(IPV4_DNS_ADDR)
        // RFC-0001 INV-5: Exclude Telepat itself from tun0 so Coordinator WSS,
        // P2P UDP/QUIC sockets, AND inbound Exit-node sockets bypass tun0 (zero loop!).
        .addDisallowedApplication(packageName)
        .establish()
        ?: throw IllegalStateException("VPN permission not granted")

    private suspend fun updateShadeLoop(id: Long) {
        while (currentCoroutineContext().isActive && sessionRunner.isCurrentSession(id)) {
            if (!screenOn.value) {
                screenOn.first { it }
                if (!sessionRunner.isCurrentSession(id)) return
            }
            val cli = engine.clientState.value
            val seed = engine.seedState.value
            val line = when (cli.status) {
                VpnStatus.CONNECTING -> getString(R.string.notif_connecting)
                VpnStatus.FAILOVER -> getString(R.string.notif_failover)
                VpnStatus.CONNECTED -> {
                    val peerTitle = cli.activePeer?.let { "${it.flagEmoji} ${it.name}" } ?: getString(R.string.app_name)
                    buildString {
                        append("$peerTitle • ↓ ${TrafficFormatter.formatSpeedBps(cli.rxSpeedBps)} ↑ ${TrafficFormatter.formatSpeedBps(cli.txSpeedBps)}")
                        if (seed.active) {
                            append(" • ")
                            append(getString(R.string.notif_dual_seed_suffix, seed.connectedFriends, seed.thanksCount))
                        }
                    }
                }
                VpnStatus.DISCONNECTED -> getString(R.string.notif_connecting)
            }
            updateNotificationForSession(id, line)
            delay(NOTIF_UPDATE_INTERVAL_MS)
        }
    }

    private fun notifyCoreNetwork(network: Network, caps: NetworkCapabilities?) {
        val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val lp = connectivity.getLinkProperties(network)
        val dnsIp = lp?.dnsServers
            ?.firstOrNull { it is Inet4Address }
            ?.hostAddress
        val dnsAddr = if (!dnsIp.isNullOrBlank()) "$dnsIp:53" else "1.1.1.1:53"
        val subnets = lp?.linkAddresses?.mapNotNull { la ->
            val host = la.address?.hostAddress?.substringBefore('%') ?: return@mapNotNull null
            if (host.isNotBlank() && la.prefixLength > 0) "$host/${la.prefixLength}" else null
        }?.distinct()?.joinToString(",")
        engine.updateNetwork(isWifi, dnsAddr, subnets)
    }

    private fun registerNetworkCallback() {
        if (networkCallbackRegistered) return
        runCatching {
            connectivity.registerDefaultNetworkCallback(networkCallback)
            networkCallbackRegistered = true
        }.onFailure {
            networkAvailable.value = true
        }
    }

    private fun unregisterNetworkCallback() {
        if (!networkCallbackRegistered) return
        runCatching { connectivity.unregisterNetworkCallback(networkCallback) }
        networkCallbackRegistered = false
    }

    private fun registerScreenReceiver() {
        if (screenReceiverRegistered) return
        val pm = getSystemService(POWER_SERVICE) as PowerManager
        screenOn.value = pm.isInteractive
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
        }
        ContextCompat.registerReceiver(this, screenReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        screenReceiverRegistered = true
    }

    private fun unregisterScreenReceiver() {
        if (!screenReceiverRegistered) return
        runCatching { unregisterReceiver(screenReceiver) }
        screenReceiverRegistered = false
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notif_channel_vpn),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun getOrCreateBuilder(): Notification.Builder {
        notificationBuilder?.let { return it }
        val launchIntent = PendingIntent.getActivity(
            this, 10,
            packageManager.getLaunchIntentForPackage(packageName),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this, 11,
            Intent(this, TelepatVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val b = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setSmallIcon(R.drawable.ic_telepat_tile)
            .setContentIntent(launchIntent)
            .addAction(Notification.Action.Builder(null, getString(R.string.action_disconnect), stopIntent).build())
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
        notificationBuilder = b
        return b
    }

    private fun showForegroundForSession(id: Long, text: String) {
        synchronized(notificationLock) {
            if (!sessionRunner.isCurrentSession(id)) return
            val notif = getOrCreateBuilder().setContentText(text).build()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFICATION_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIFICATION_ID, notif)
            }
        }
    }

    private fun updateNotificationForSession(id: Long, text: String) {
        synchronized(notificationLock) {
            if (!sessionRunner.isCurrentSession(id)) return
            val notif = getOrCreateBuilder().setContentText(text).build()
            getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notif)
        }
    }
}
