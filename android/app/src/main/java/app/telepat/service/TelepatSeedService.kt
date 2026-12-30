package app.telepat.service

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.BatteryManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.content.ContextCompat
import app.telepat.R
import app.telepat.TelepatApplication
import app.telepat.data.SeedPolicy
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.net.Inet4Address
import java.util.Collections

/**
 * Standalone Seeder Foreground Service (RFC-0001 §8.1).
 * Runs WITHOUT claiming the Android VpnService slot when the user only wants to seed
 * internet to friends, and cooperates smoothly with TelepatVpnService in Dual-Mode.
 *
 * Enforces battery threshold, Wi-Fi-only guard, foreign VPN detection (auto-DRAIN),
 * holds a persistent PARTIAL_WAKE_LOCK (+ WifiLock on Wi-Fi) for the full active
 * seeding lifetime so Go Core timers, STUN pinholes, Coordinator WSS, and QUIC exit
 * sessions stay alive while the screen is off, and releases locks immediately on pause/stop.
 */
class TelepatSeedService : Service() {

    companion object {
        const val ACTION_START = "app.telepat.SEED_START"
        const val ACTION_STOP = "app.telepat.SEED_STOP"

        private const val CHANNEL_ID = "telepat_seed_live"
        private const val NOTIFICATION_ID = 102
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val engine by lazy { (application as TelepatApplication).engine }
    private val connectivity by lazy { getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager }
    private val powerManager by lazy { getSystemService(POWER_SERVICE) as PowerManager }
    private val wifiManager by lazy {
        applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    }

    private val powerLock = Any()
    private val wakeLock: PowerManager.WakeLock by lazy {
        powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Telepat:SeedActive").apply {
            setReferenceCounted(false)
        }
    }
    private val wifiLock: WifiManager.WifiLock? by lazy {
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            WifiManager.WIFI_MODE_FULL_LOW_LATENCY
        } else {
            @Suppress("DEPRECATION")
            WifiManager.WIFI_MODE_FULL_HIGH_PERF
        }
        wifiManager?.createWifiLock(mode, "Telepat:SeedWifi")?.apply {
            setReferenceCounted(false)
        }
    }

    private val notificationLock = Any()
    private var notificationBuilder: Notification.Builder? = null
    private var lastNotificationKey: Pair<String, String>? = null

    private var stateObserveJob: Job? = null
    private var receiversRegistered = false
    private val activeWifiNetworks = Collections.synchronizedSet(HashSet<Network>())
    @Volatile
    private var lastDefaultNetwork: Network? = null

    private val batteryReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != Intent.ACTION_BATTERY_CHANGED) return
            val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, 100)
            val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, 100).coerceAtLeast(1)
            val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
            val pct = (level * 100) / scale
            val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
                status == BatteryManager.BATTERY_STATUS_FULL
            engine.updateBattery(pct, charging)
            syncRuntimeState()
        }
    }

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_SCREEN_ON && engine.seedState.value.enabled) {
                refreshNotification(force = true)
            }
        }
    }

    private val defaultNetCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val caps = connectivity.getNetworkCapabilities(network)
            val lp = connectivity.getLinkProperties(network)
            val prev = lastDefaultNetwork
            val routeSwitched = prev != null && prev != network
            lastDefaultNetwork = network
            applyDefaultNetworkSnapshot(caps, lp, routeSwitched = routeSwitched)
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (lastDefaultNetwork == null) {
                lastDefaultNetwork = network
            }
            val lp = connectivity.getLinkProperties(network)
            applyDefaultNetworkSnapshot(caps, lp, routeSwitched = false)
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            if (lastDefaultNetwork == null) {
                lastDefaultNetwork = network
            }
            val caps = connectivity.getNetworkCapabilities(network)
            applyDefaultNetworkSnapshot(caps, linkProperties, routeSwitched = false)
        }

        override fun onLost(network: Network) {
            if (lastDefaultNetwork == network) {
                lastDefaultNetwork = null
            }
            updateNetworkFlagsSnapshot()
            syncRuntimeState()
        }
    }

    // Tracks Wi-Fi availability independently from the default network so wifiOnly stays accurate
    // even when a third-party VPN is active and does not propagate TRANSPORT_WIFI in its capabilities.
    private val wifiNetCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            activeWifiNetworks.add(network)
            val wifiLp = connectivity.getLinkProperties(network)
            // Do not overwrite VPN DNS with local Wi-Fi LAN router DNS (unreachable inside full-tunnel VPN).
            val dns = if (engine.hasForeignVpn) null else extractDnsServer(wifiLp)
            val subnets = collectActiveLocalSubnets(wifiLp)
            engine.updateNetwork(isWifi = true, dnsServer = dns, localSubnets = subnets)
            syncRuntimeState()
        }

        override fun onLost(network: Network) {
            activeWifiNetworks.remove(network)
            if (activeWifiNetworks.isEmpty()) {
                val activeNet = connectivity.activeNetwork
                val activeCaps = activeNet?.let { connectivity.getNetworkCapabilities(it) }
                val activeLp = activeNet?.let { connectivity.getLinkProperties(it) }
                val dns = extractDnsServer(activeLp)
                val subnets = collectActiveLocalSubnets(activeLp)
                engine.updateNetwork(
                    isWifi = activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true,
                    dnsServer = dns,
                    localSubnets = subnets,
                )
            }
            syncRuntimeState()
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        updateNetworkFlagsSnapshot()
        registerSystemMonitors()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSeeding()
            return START_NOT_STICKY
        }
        startSeeding()
        return START_STICKY
    }

    override fun onDestroy() {
        stopSeedingInternal()
        unregisterSystemMonitors()
        scope.cancel()
        super.onDestroy()
    }

    private fun startSeeding() {
        scope.launch { engine.prefs.setSeedEnabled(true) }
        val pause = engine.evaluateSeedPauseReason()
        engine.updateSeedState {
            it.copy(
                enabled = true,
                active = pause == null,
                pauseReason = pause,
            )
        }
        syncPowerLocks(seedActive = pause == null, isWifi = engine.isWifiConnected)

        val notif = buildNotification(forceKeyUpdate = true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notif)
        }

        if (stateObserveJob?.isActive != true) {
            stateObserveJob = scope.launch {
                engine.seedState.collect { st ->
                    if (!st.enabled) {
                        releaseAllPowerLocks()
                        return@collect
                    }
                    syncPowerLocks(seedActive = st.active, isWifi = engine.isWifiConnected)
                    if (powerManager.isInteractive) {
                        refreshNotification(force = false)
                    }
                }
            }
        }
    }

    private fun stopSeeding() {
        scope.launch { engine.prefs.setSeedEnabled(false) }
        stopSeedingInternal()
        stopSelf()
    }

    private fun stopSeedingInternal() {
        stateObserveJob?.cancel()
        stateObserveJob = null
        releaseAllPowerLocks()
        synchronized(notificationLock) {
            lastNotificationKey = null
        }
        engine.updateSeedState {
            it.copy(
                enabled = false,
                active = false,
                pauseReason = null,
                connectedFriends = 0,
                connectedClients = emptyList(),
                currentSpeedBps = 0L,
                rxSpeedBps = 0L,
                txSpeedBps = 0L,
            )
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun applyDefaultNetworkSnapshot(
        caps: NetworkCapabilities?,
        lp: LinkProperties?,
        routeSwitched: Boolean = false,
    ) {
        val hasVpnTransport = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        engine.updateForeignVpn(hasVpnTransport, routeSwitched = routeSwitched)
        val isWifi = activeWifiNetworks.isNotEmpty() ||
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val dns = extractDnsServer(lp) ?: if (hasVpnTransport) "1.1.1.1:53" else null
        val subnets = collectActiveLocalSubnets(lp)
        engine.updateNetwork(isWifi = isWifi, dnsServer = dns, localSubnets = subnets)
        syncRuntimeState()
    }

    private fun syncRuntimeState() {
        val cur = engine.seedState.value
        if (!cur.enabled) {
            releaseAllPowerLocks()
            return
        }
        engine.syncExitPolicyToCore()
        val updated = engine.seedState.value
        syncPowerLocks(seedActive = updated.active, isWifi = engine.isWifiConnected)
        if (powerManager.isInteractive) {
            refreshNotification(force = false)
        }
    }

    private fun updateNetworkFlagsSnapshot() {
        val activeNet = connectivity.activeNetwork
        lastDefaultNetwork = activeNet
        val caps = activeNet?.let { connectivity.getNetworkCapabilities(it) }
        val lp = activeNet?.let { connectivity.getLinkProperties(it) }
        val isWifi = activeWifiNetworks.isNotEmpty() ||
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val hasVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        engine.updateForeignVpn(hasVpn)
        val dns = extractDnsServer(lp) ?: if (hasVpn) "1.1.1.1:53" else null
        val subnets = collectActiveLocalSubnets(lp)
        engine.updateNetwork(isWifi = isWifi, dnsServer = dns, localSubnets = subnets)
    }

    private fun extractDnsServer(lp: LinkProperties?): String? {
        val ip = lp?.dnsServers
            ?.firstOrNull { it is Inet4Address }
            ?.hostAddress
        return ip?.takeIf { it.isNotBlank() }?.let { "$it:53" }
    }

    private fun collectActiveLocalSubnets(primaryLp: LinkProperties?): String {
        val out = LinkedHashSet<String>()
        fun addFrom(lp: LinkProperties?) {
            if (lp == null) return
            for (la in lp.linkAddresses) {
                val host = la.address?.hostAddress?.substringBefore('%') ?: continue
                if (host.isNotBlank() && la.prefixLength > 0) {
                    out.add("$host/${la.prefixLength}")
                }
            }
        }
        addFrom(primaryLp)
        synchronized(activeWifiNetworks) {
            for (net in activeWifiNetworks) {
                addFrom(connectivity.getLinkProperties(net))
            }
        }
        return out.joinToString(",")
    }

    private fun registerSystemMonitors() {
        if (receiversRegistered) return
        ContextCompat.registerReceiver(
            this,
            batteryReceiver,
            IntentFilter(Intent.ACTION_BATTERY_CHANGED),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        ContextCompat.registerReceiver(
            this,
            screenReceiver,
            IntentFilter(Intent.ACTION_SCREEN_ON),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        runCatching { connectivity.registerDefaultNetworkCallback(defaultNetCallback) }
        runCatching {
            val wifiReq = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            connectivity.registerNetworkCallback(wifiReq, wifiNetCallback)
        }
        receiversRegistered = true
    }

    private fun unregisterSystemMonitors() {
        if (!receiversRegistered) return
        runCatching { unregisterReceiver(batteryReceiver) }
        runCatching { unregisterReceiver(screenReceiver) }
        runCatching { connectivity.unregisterNetworkCallback(defaultNetCallback) }
        runCatching { connectivity.unregisterNetworkCallback(wifiNetCallback) }
        activeWifiNetworks.clear()
        lastDefaultNetwork = null
        receiversRegistered = false
    }

    // Held intentionally for the active seeding lifetime; released on pause/stop/onDestroy.
    @SuppressLint("WakelockTimeout")
    private fun syncPowerLocks(seedActive: Boolean, isWifi: Boolean) {
        synchronized(powerLock) {
            if (seedActive) {
                runCatching {
                    if (!wakeLock.isHeld) wakeLock.acquire()
                }
            } else {
                runCatching {
                    if (wakeLock.isHeld) wakeLock.release()
                }
            }

            val wl = wifiLock
            if (wl != null) {
                if (seedActive && isWifi) {
                    runCatching {
                        if (!wl.isHeld) wl.acquire()
                    }
                } else {
                    runCatching {
                        if (wl.isHeld) wl.release()
                    }
                }
            }
        }
    }

    private fun releaseAllPowerLocks() {
        synchronized(powerLock) {
            runCatching {
                if (wakeLock.isHeld) wakeLock.release()
            }
            runCatching {
                val wl = wifiLock
                if (wl?.isHeld == true) wl.release()
            }
        }
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        // IMPORTANCE_LOW: silent yet visible in the notification shade with live stats & thanks count.
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notif_channel_seed),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun refreshNotification(force: Boolean) {
        val notif = synchronized(notificationLock) {
            val (title, text) = computeNotificationContent()
            val key = title to text
            if (!force && key == lastNotificationKey) return
            lastNotificationKey = key
            getOrCreateBuilder().setContentTitle(title).setContentText(text).build()
        }
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notif)
    }

    private fun buildNotification(forceKeyUpdate: Boolean = false): Notification {
        return synchronized(notificationLock) {
            val (title, text) = computeNotificationContent()
            if (forceKeyUpdate) {
                lastNotificationKey = title to text
            }
            getOrCreateBuilder().setContentTitle(title).setContentText(text).build()
        }
    }

    private fun getOrCreateBuilder(): Notification.Builder {
        return notificationBuilder ?: run {
            val launchIntent = PendingIntent.getActivity(
                this, 20,
                packageManager.getLaunchIntentForPackage(packageName),
                PendingIntent.FLAG_IMMUTABLE,
            )
            val stopIntent = PendingIntent.getService(
                this, 21,
                Intent(this, TelepatSeedService::class.java).setAction(ACTION_STOP),
                PendingIntent.FLAG_IMMUTABLE,
            )
            Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_telepat_tile)
                .setContentIntent(launchIntent)
                .addAction(Notification.Action.Builder(null, getString(R.string.action_stop_seed), stopIntent).build())
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .also { notificationBuilder = it }
        }
    }

    private fun computeNotificationContent(): Pair<String, String> {
        val state = engine.seedState.value
        val title = when {
            !state.active -> getString(R.string.notif_seed_title_paused)
            engine.isPublicExitEnabled() -> getString(R.string.notif_seed_title_active_public)
            else -> getString(R.string.notif_seed_title_active)
        }
        val text = if (!state.active) {
            when (state.pauseReason) {
                SeedPolicy.PAUSE_FOREIGN_VPN -> getString(R.string.seed_pause_foreign_vpn)
                SeedPolicy.PAUSE_WIFI_ONLY -> getString(R.string.seed_pause_wifi_only)
                SeedPolicy.PAUSE_CHARGING_ONLY -> getString(R.string.seed_pause_charging_only)
                SeedPolicy.PAUSE_LOW_BATTERY -> getString(R.string.seed_pause_low_battery)
                SeedPolicy.PAUSE_VOLUME_LIMIT -> getString(R.string.seed_pause_volume_limit)
                else -> getString(R.string.notif_seed_title_paused)
            }
        } else {
            getString(
                R.string.notif_seed_summary,
                state.connectedFriends,
                TrafficFormatter.formatBytes(state.sessionSeededBytes),
                state.thanksCount,
            )
        }
        return title to text
    }
}
