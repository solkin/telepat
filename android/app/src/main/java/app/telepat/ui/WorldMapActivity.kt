package app.telepat.ui

import android.content.Intent
import android.content.res.ColorStateList
import android.net.VpnService
import android.os.Bundle
import android.view.View
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.updatePadding
import androidx.core.widget.ImageViewCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import app.telepat.R
import app.telepat.TelepatApplication
import app.telepat.data.VpnStatus
import app.telepat.databinding.ActivityWorldMapBinding
import app.telepat.service.TelepatVpnService
import com.google.android.material.color.MaterialColors
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/**
 * Full-screen interactive world map Activity with native edge-to-edge, Material You DynamicColors,
 * MaterialToolbar navigation, pinch-to-zoom LOD dot map, and one-tap peer connection.
 */
class WorldMapActivity : AppCompatActivity() {

    private lateinit var binding: ActivityWorldMapBinding
    private val engine by lazy { (application as TelepatApplication).engine }

    private var pendingVpnPeerId: String? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            launchVpnService(pendingVpnPeerId)
        } else {
            Haptics.reject(binding.root)
        }
        pendingVpnPeerId = null
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        binding = ActivityWorldMapBinding.inflate(layoutInflater)
        setContentView(binding.root)

        ViewCompat.setOnApplyWindowInsetsListener(binding.worldMapRoot) { v, insets ->
            val sys = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            v.updatePadding(left = sys.left, top = sys.top, right = sys.right, bottom = sys.bottom)
            insets
        }

        binding.toolbarWorldMap.setNavigationOnClickListener {
            Haptics.select(it)
            finish()
        }

        binding.btnMapZoomIn.setOnClickListener { binding.fullscreenWorldMap.zoomIn() }
        binding.btnMapZoomOut.setOnClickListener { binding.fullscreenWorldMap.zoomOut() }
        binding.btnMapZoomReset.setOnClickListener { binding.fullscreenWorldMap.resetView() }

        binding.fullscreenWorldMap.onPeerSelected = { peer ->
            engine.selectPeer(peer.peerId)
        }

        binding.btnFsConnect.setOnClickListener { btn ->
            val state = engine.clientState.value
            val target = engine.getSelectedOrBestPeer()
            when {
                state.status == VpnStatus.DISCONNECTED -> {
                    Haptics.toggle(btn, true)
                    requestConnectVpn(target?.peerId)
                }
                target != null && target.peerId != state.activePeer?.peerId -> {
                    Haptics.confirm(btn)
                    startService(
                        Intent(this, TelepatVpnService::class.java)
                            .setAction(TelepatVpnService.ACTION_SWITCH_PEER)
                            .putExtra(TelepatVpnService.EXTRA_PEER_ID, target.peerId)
                    )
                }
                else -> {
                    Haptics.toggle(btn, false)
                    startService(
                        Intent(this, TelepatVpnService::class.java).setAction(TelepatVpnService.ACTION_STOP)
                    )
                }
            }
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                combine(
                    engine.peers,
                    engine.selectedPeerId,
                    engine.clientState,
                    engine.observedCountry,
                    engine.seedState,
                ) { peers, selectedId, client, ownCountry, seed ->
                    MapUiState(peers, selectedId, client, ownCountry, seed.active)
                }.collect { state ->
                    val peers = state.peers
                    val selectedId = state.selectedId
                    val client = state.client
                    val connectedId = if (client.status != VpnStatus.DISCONNECTED) client.activePeer?.peerId else null
                    binding.fullscreenWorldMap.setData(
                        peers = peers,
                        selectedPeerId = selectedId,
                        connectedPeerId = connectedId,
                        ownCountryCode = state.ownCountry,
                        isSeeding = state.isSeeding,
                    )

                    val peer = peers.firstOrNull { it.peerId == selectedId } ?: peers.firstOrNull()
                    if (peer == null) {
                        binding.cardFullscreenSelected.visibility = View.GONE
                        return@collect
                    }
                    binding.cardFullscreenSelected.visibility = View.VISIBLE
                    binding.txtFsFlag.text = peer.flagEmoji
                    binding.txtFsName.text = peer.name
                    val statusLabel = if (peer.online && peer.exitReady) {
                        getString(R.string.peer_status_online)
                    } else {
                        getString(R.string.peer_status_offline)
                    }
                    binding.txtFsSub.text = if (peer.isPublic) {
                        "${peer.countryDisplayName} • ${getString(R.string.peer_badge_public)} • $statusLabel"
                    } else {
                        "${peer.countryDisplayName} • $statusLabel"
                    }

                    val rankTitle = getString(peer.seederRank.titleRes)
                    binding.txtFsRank.text = rankTitle
                    val likes = peer.thanksCount
                    binding.txtFsLikes.text = likes.toString()
                    val heartColor = if (likes > 0L) {
                        ContextCompat.getColor(this@WorldMapActivity, R.color.kudos_rose)
                    } else {
                        MaterialColors.getColor(binding.imgFsLikesHeart, com.google.android.material.R.attr.colorOnSurfaceVariant, 0xFF888888.toInt())
                    }
                    ImageViewCompat.setImageTintList(binding.imgFsLikesHeart, ColorStateList.valueOf(heartColor))

                    val isConnected = client.status != VpnStatus.DISCONNECTED
                    val isDifferent = isConnected && peer.peerId != client.activePeer?.peerId
                    binding.btnFsConnect.setText(
                        when {
                            isDifferent -> R.string.switch_peer_action
                            client.status == VpnStatus.DISCONNECTED -> R.string.connect_action
                            client.status == VpnStatus.CONNECTING -> R.string.status_connecting
                            client.status == VpnStatus.FAILOVER -> R.string.status_failover
                            else -> R.string.disconnect_action
                        }
                    )
                }
            }
        }
    }

    private fun requestConnectVpn(peerId: String?) {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            pendingVpnPeerId = peerId
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            launchVpnService(peerId)
        }
    }

    private fun launchVpnService(peerId: String?) {
        val intent = Intent(this, TelepatVpnService::class.java)
            .setAction(TelepatVpnService.ACTION_START)
            .apply {
                if (!peerId.isNullOrBlank()) putExtra(TelepatVpnService.EXTRA_PEER_ID, peerId)
            }
        startForegroundService(intent)
    }

    private data class MapUiState(
        val peers: List<app.telepat.data.PeerNode>,
        val selectedId: String?,
        val client: app.telepat.data.ClientConnectionState,
        val ownCountry: String,
        val isSeeding: Boolean,
    )
}
