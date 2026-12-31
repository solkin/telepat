package app.telepat.service

import android.annotation.SuppressLint
import android.app.ActivityManager
import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import app.telepat.R
import app.telepat.TelepatApplication
import app.telepat.data.VpnStatus
import app.telepat.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Quick Settings Tile:
 *  - Verifies real running service via ActivityManager so it never shows stale ACTIVE state
 *  - Reflects Client VPN, Seeding, or Dual-Mode status + thanks count in subtitle
 *  - Handles API 34+ startActivityAndCollapse(PendingIntent) cleanly
 */
class TelepatTileService : TileService() {

    private val scope = CoroutineScope(Dispatchers.Main + SupervisorJob())
    private var listenJob: Job? = null

    private val engine by lazy { (application as TelepatApplication).engine }

    override fun onStartListening() {
        super.onStartListening()
        updateTile()

        listenJob?.cancel()
        listenJob = scope.launch {
            launch { engine.clientState.collect { updateTile() } }
            launch { engine.seedState.collect { updateTile() } }
        }
    }

    override fun onStopListening() {
        listenJob?.cancel()
        listenJob = null
        super.onStopListening()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        val vpnRunning = isServiceRunning(TelepatVpnService::class.java.name)
        val client = engine.clientState.value

        if (vpnRunning && client.status != VpnStatus.DISCONNECTED) {
            runCatching {
                startService(Intent(this, TelepatVpnService::class.java).setAction(TelepatVpnService.ACTION_STOP))
            }
            return
        }

        if (VpnService.prepare(this) != null) {
            openMainActivity(autostartVpn = true)
            return
        }

        val target = engine.resolveConnectablePeer()
        if (target != null) {
            startForegroundService(
                Intent(this, TelepatVpnService::class.java)
                    .setAction(TelepatVpnService.ACTION_START)
                    .putExtra(TelepatVpnService.EXTRA_PEER_ID, target.peerId)
            )
        } else {
            openMainActivity(autostartVpn = false)
        }
    }

    private fun updateTile() {
        val tile = qsTile ?: return
        val vpnRunning = isServiceRunning(TelepatVpnService::class.java.name)
        val seedRunning = isServiceRunning(TelepatSeedService::class.java.name)
        val client = engine.clientState.value
        val seed = engine.seedState.value

        tile.icon = Icon.createWithResource(applicationContext, R.drawable.ic_telepat_tile)

        when {
            vpnRunning && client.status == VpnStatus.CONNECTED -> {
                tile.state = Tile.STATE_ACTIVE
                val peer = client.activePeer
                tile.subtitle = if (seedRunning && seed.active) {
                    getString(R.string.tile_dual_mode, peer?.flagEmoji ?: "🌐", seed.thanksCount)
                } else {
                    peer?.let { "${it.flagEmoji} ${it.name} • ${it.qualityPct}%" }
                        ?: getString(R.string.status_connected)
                }
            }
            vpnRunning && (client.status == VpnStatus.CONNECTING || client.status == VpnStatus.FAILOVER) -> {
                tile.state = Tile.STATE_ACTIVE
                tile.subtitle = getString(R.string.status_connecting)
            }
            seedRunning && seed.active -> {
                tile.state = Tile.STATE_ACTIVE
                tile.subtitle = getString(R.string.tile_seeding, seed.connectedFriends, seed.thanksCount)
            }
            else -> {
                tile.state = Tile.STATE_INACTIVE
                tile.subtitle = getString(R.string.status_disconnected)
            }
        }
        tile.updateTile()
    }

    private fun isServiceRunning(className: String): Boolean {
        val am = getSystemService(ACTIVITY_SERVICE) as? ActivityManager ?: return false
        @Suppress("DEPRECATION")
        return am.getRunningServices(Int.MAX_VALUE).any { it.service.className == className }
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun openMainActivity(autostartVpn: Boolean) {
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            .putExtra(MainActivity.EXTRA_AUTOSTART_VPN, autostartVpn)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pending = PendingIntent.getActivity(
                this, 0, intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
