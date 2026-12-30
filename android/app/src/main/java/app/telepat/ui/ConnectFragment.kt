package app.telepat.ui

import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import androidx.core.content.ContextCompat
import androidx.core.widget.ImageViewCompat
import androidx.core.widget.doAfterTextChanged
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import app.telepat.R
import app.telepat.TelepatApplication
import app.telepat.data.ClientConnectionState
import app.telepat.data.CountryDirectory
import app.telepat.data.CountryFilterOption
import app.telepat.data.PeerListFilter
import app.telepat.data.PeerNode
import app.telepat.data.SeedState
import app.telepat.data.VpnStatus
import app.telepat.databinding.FragmentConnectBinding
import app.telepat.databinding.SheetPeerDetailsBinding
import app.telepat.net.CoordLinkState
import app.telepat.service.TrafficFormatter
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.chip.Chip
import com.google.android.material.color.MaterialColors
import com.google.android.material.shape.ShapeAppearanceModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

class ConnectFragment : Fragment() {

    private companion object {
        const val KEY_SEARCH_QUERY = "peer_search_query"
        const val KEY_COUNTRY_FILTER = "peer_country_filter"
        const val KEY_SEARCH_OPEN = "peer_search_open"
    }

    private var _binding: FragmentConnectBinding? = null
    private val binding get() = _binding!!

    private val engine by lazy { (requireActivity().application as TelepatApplication).engine }
    private lateinit var peerAdapter: PeerAdapter

    private val searchQuery = MutableStateFlow("")
    private val selectedCountry = MutableStateFlow<String?>(null)
    private var searchOpen = false

    private var lastCountryOptions: List<CountryFilterOption> = emptyList()
    private var lastTotalPeersForChips: Int = -1
    private var suppressChipListener = false
    private var currentPeer: PeerNode? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) {
            searchQuery.value = savedInstanceState.getString(KEY_SEARCH_QUERY, "")
            selectedCountry.value = savedInstanceState.getString(KEY_COUNTRY_FILTER)
            searchOpen = savedInstanceState.getBoolean(KEY_SEARCH_OPEN, false)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(KEY_SEARCH_QUERY, searchQuery.value)
        outState.putString(KEY_COUNTRY_FILTER, selectedCountry.value)
        outState.putBoolean(KEY_SEARCH_OPEN, searchOpen)
    }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View {
        _binding = FragmentConnectBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        peerAdapter = PeerAdapter { peer ->
            Haptics.select(binding.recyclerPeers)
            engine.selectPeer(peer.peerId)
            binding.worldMapView.focusOnPeer(peer, 2.2f)
        }
        binding.recyclerPeers.layoutManager = LinearLayoutManager(requireContext())
        binding.recyclerPeers.adapter = peerAdapter

        binding.worldMapView.onPeerSelected = { peer ->
            engine.selectPeer(peer.peerId)
        }

        binding.btnExpandMap.setOnClickListener {
            Haptics.select(it)
            startActivity(Intent(requireContext(), WorldMapActivity::class.java))
        }

        binding.pillShareStatus.setOnClickListener {
            Haptics.select(it)
            (activity as? MainActivity)?.navigateToTab(R.id.nav_seed)
        }

        binding.btnSettings.setOnClickListener {
            Haptics.select(it)
            (activity as? MainActivity)?.openSettings()
        }

        binding.dockPeerHeader.setOnClickListener {
            Haptics.select(it)
            currentPeer?.let(::showPeerDetailsSheet)
        }

        binding.btnConnect.setOnClickListener { btn ->
            performConnectAction(btn)
        }

        binding.btnSayThanks.setOnClickListener { btn ->
            Haptics.confirm(btn)
            btn.animate().scaleX(1.14f).scaleY(1.14f).setDuration(110L).withEndAction {
                btn.animate().scaleX(1f).scaleY(1f).setDuration(160L).start()
            }.start()
            engine.sendThanksToActivePeer()
        }

        binding.btnEmptyAddFriend.setOnClickListener {
            Haptics.select(it)
            (activity as? MainActivity)?.navigateToTab(R.id.nav_friends)
        }

        setupSearchAndFilterControls()

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    engine.coordLinkState.collect(::renderCoordStatus)
                }
                launch {
                    val coreFlow = combine(
                        engine.peers,
                        engine.selectedPeerId,
                        engine.clientState,
                        engine.seedState,
                        engine.observedCountry,
                    ) { peers, selectedId, client, seed, ownCountry ->
                        CoreUiState(peers, selectedId, client, seed, ownCountry)
                    }
                    combine(
                        coreFlow,
                        searchQuery,
                        selectedCountry,
                    ) { core, query, country ->
                        ConnectUiState(core, query, country)
                    }.collect(::renderState)
                }
            }
        }
    }

    private fun performConnectAction(btn: View) {
        val act = activity as? MainActivity ?: return
        val state = engine.clientState.value
        val target = engine.getSelectedOrBestPeer()
        when {
            state.status == VpnStatus.DISCONNECTED -> {
                Haptics.toggle(btn, true)
                act.requestConnectVpn(target?.peerId)
            }
            target != null && target.peerId != state.activePeer?.peerId -> {
                Haptics.confirm(btn)
                act.requestSwitchPeer(target.peerId)
            }
            else -> {
                Haptics.toggle(btn, false)
                act.requestDisconnectVpn()
            }
        }
    }

    private fun setupSearchAndFilterControls() {
        val initialQuery = searchQuery.value
        if (initialQuery.isNotEmpty()) {
            searchOpen = true
            binding.editPeerSearch.setText(initialQuery)
            binding.editPeerSearch.setSelection(initialQuery.length)
        }
        binding.searchBarCard.visibility = if (searchOpen) View.VISIBLE else View.GONE

        binding.btnToggleSearch.setOnClickListener {
            Haptics.tick(it)
            searchOpen = !searchOpen
            binding.searchBarCard.visibility = if (searchOpen) View.VISIBLE else View.GONE
            if (searchOpen) {
                binding.editPeerSearch.requestFocus()
                val imm = requireContext().getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
                imm?.showSoftInput(binding.editPeerSearch, InputMethodManager.SHOW_IMPLICIT)
            } else {
                hideKeyboard(binding.editPeerSearch)
                binding.editPeerSearch.setText("")
                binding.editPeerSearch.clearFocus()
            }
        }

        binding.editPeerSearch.doAfterTextChanged { editable ->
            val text = editable?.toString().orEmpty()
            if (searchQuery.value != text) {
                searchQuery.value = text
            }
        }

        binding.editPeerSearch.setOnEditorActionListener { v, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_SEARCH) {
                hideKeyboard(v)
                v.clearFocus()
                true
            } else {
                false
            }
        }

        binding.btnClearSearch.setOnClickListener {
            Haptics.tick(it)
            binding.editPeerSearch.setText("")
            hideKeyboard(binding.editPeerSearch)
            searchOpen = false
            binding.searchBarCard.visibility = View.GONE
        }

        binding.btnResetFilter.setOnClickListener {
            Haptics.tick(it)
            selectedCountry.value = null
            binding.editPeerSearch.setText("")
            searchOpen = false
            binding.searchBarCard.visibility = View.GONE
            binding.worldMapView.resetView()
        }
    }

    private fun hideKeyboard(v: View) {
        val imm = requireContext().getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
        imm?.hideSoftInputFromWindow(v.windowToken, 0)
    }

    private fun renderCoordStatus(state: CoordLinkState) {
        when (state) {
            CoordLinkState.ONLINE -> {
                binding.txtCoordWarning.visibility = View.GONE
            }
            CoordLinkState.CONNECTING -> {
                binding.txtCoordWarning.visibility = View.VISIBLE
                binding.txtCoordWarning.setText(R.string.status_coord_connecting)
            }
            CoordLinkState.AUTH_ERROR -> {
                binding.txtCoordWarning.visibility = View.VISIBLE
                binding.txtCoordWarning.setText(R.string.status_coord_auth_err)
            }
            CoordLinkState.OFFLINE -> {
                binding.txtCoordWarning.visibility = View.VISIBLE
                binding.txtCoordWarning.setText(R.string.status_coord_offline)
            }
        }
    }

    private fun renderState(ui: ConnectUiState) {
        val peers = ui.core.peers
        val selectedId = ui.core.selectedId
        val client = ui.core.client
        val seed = ui.core.seed
        val ownCountry = ui.core.ownCountry

        val connectedId = if (client.status != VpnStatus.DISCONNECTED) client.activePeer?.peerId else null
        binding.worldMapView.setData(
            peers = peers,
            selectedPeerId = selectedId,
            connectedPeerId = connectedId,
            ownCountryCode = ownCountry,
            isSeeding = seed.active,
        )

        renderSharePill(seed, ownCountry)

        val hasPeers = peers.isNotEmpty()
        binding.cardConnectDock.visibility = if (hasPeers) View.VISIBLE else View.GONE
        binding.cardEmptyPeers.visibility = if (hasPeers) View.GONE else View.VISIBLE
        binding.peersFilterContainer.visibility = if (hasPeers) View.VISIBLE else View.GONE

        if (hasPeers) {
            val countryOptions = PeerListFilter.buildCountryOptions(peers)
            val activeCountry = ui.countryFilter?.takeIf { code ->
                countryOptions.any { it.countryCode == code }
            }
            if (activeCountry != ui.countryFilter) {
                selectedCountry.value = activeCountry
            }
            renderCountryChips(countryOptions, peers.size, activeCountry)

            val filteredPeers = PeerListFilter.filter(
                peers = peers,
                selectedCountryCode = activeCountry,
                query = ui.query,
                rankTitleProvider = { getString(it.titleRes) },
            )
            peerAdapter.submit(filteredPeers, selectedId, connectedId)
            val hasFiltered = filteredPeers.isNotEmpty()
            binding.recyclerPeers.visibility = if (hasFiltered) View.VISIBLE else View.GONE
            binding.cardFilterEmpty.visibility = if (hasFiltered) View.GONE else View.VISIBLE
        } else {
            peerAdapter.submit(emptyList(), selectedId, connectedId)
            binding.recyclerPeers.visibility = View.GONE
            binding.cardFilterEmpty.visibility = View.GONE
            currentPeer = null
            return
        }

        val peer = peers.firstOrNull { it.peerId == selectedId } ?: peers.firstOrNull() ?: return
        currentPeer = peer
        renderDock(peer, client)
    }

    private fun renderSharePill(seed: SeedState, ownCountry: String) {
        val flag = CountryDirectory.flagFor(ownCountry)
        if (seed.active) {
            val bg = MaterialColors.getColor(binding.pillShareStatus, com.google.android.material.R.attr.colorTertiaryContainer, 0xFF89F8C7.toInt())
            val fg = MaterialColors.getColor(binding.pillShareStatus, com.google.android.material.R.attr.colorOnTertiaryContainer, 0xFF002114.toInt())
            binding.pillShareStatus.setCardBackgroundColor(bg)
            binding.txtSharePill.setTextColor(fg)
            ImageViewCompat.setImageTintList(binding.imgShareDot, ColorStateList.valueOf(fg))
            binding.txtSharePill.text = if (seed.connectedFriends > 0) {
                getString(R.string.connect_share_pill_active_count, seed.connectedFriends)
            } else {
                getString(R.string.connect_share_pill_active, flag)
            }
        } else {
            val bg = MaterialColors.getColor(binding.pillShareStatus, com.google.android.material.R.attr.colorSurfaceContainerHigh, 0xFFE6E8EE.toInt())
            val fg = MaterialColors.getColor(binding.pillShareStatus, com.google.android.material.R.attr.colorOnSurfaceVariant, 0xFF43474E.toInt())
            binding.pillShareStatus.setCardBackgroundColor(bg)
            binding.txtSharePill.setTextColor(fg)
            ImageViewCompat.setImageTintList(binding.imgShareDot, ColorStateList.valueOf(fg))
            binding.txtSharePill.setText(R.string.connect_share_pill_off)
        }
    }

    private fun renderDock(peer: PeerNode, client: ClientConnectionState) {
        val isConnected = client.status != VpnStatus.DISCONNECTED
        val isActivePeer = isConnected && peer.peerId == client.activePeer?.peerId
        val isDifferentPeerSelected = isConnected && !isActivePeer
        val showHint = !isConnected && (activity as? MainActivity)?.showFirstRunConnectHint == true

        binding.txtDockFlag.text = peer.flagEmoji
        binding.txtDockName.text = peer.name

        binding.txtDockMeta.text = when {
            isActivePeer && client.status == VpnStatus.CONNECTED -> {
                val traffic = getString(
                    R.string.session_active_detail,
                    TrafficFormatter.formatBytes(client.sessionRxBytes),
                    TrafficFormatter.formatBytes(client.sessionTxBytes),
                )
                "${peer.countryDisplayName} • $traffic"
            }
            isActivePeer && client.status == VpnStatus.CONNECTING -> getString(R.string.status_connecting)
            isActivePeer && client.status == VpnStatus.FAILOVER -> getString(R.string.status_failover)
            showHint -> getString(R.string.connect_first_run_hint)
            else -> {
                val signal = when {
                    !peer.online || !peer.exitReady -> getString(R.string.peer_status_offline)
                    peer.qualityPct >= 80 -> getString(R.string.signal_excellent)
                    peer.qualityPct >= 50 -> getString(R.string.signal_good)
                    peer.qualityPct > 0 -> getString(R.string.signal_fair)
                    else -> getString(R.string.signal_ready)
                }
                "${peer.countryDisplayName} • $signal"
            }
        }

        if (peer.qualityPct > 0) {
            binding.txtDockQuality.visibility = View.VISIBLE
            binding.txtDockQuality.text = getString(R.string.peer_quality_badge, peer.qualityPct)
            binding.txtDockQuality.setTextColor(qualityColor(peer.qualityPct))
        } else {
            binding.txtDockQuality.visibility = View.GONE
        }

        // Expressive dock color & button shape morph when connected!
        val dockBgAttr = if (isActivePeer) {
            com.google.android.material.R.attr.colorPrimaryContainer
        } else {
            com.google.android.material.R.attr.colorSurfaceContainerHigh
        }
        binding.cardConnectDock.setCardBackgroundColor(
            MaterialColors.getColor(binding.cardConnectDock, dockBgAttr, 0xFFE6E8EE.toInt())
        )

        val density = resources.displayMetrics.density
        binding.btnConnect.cornerRadius = ((if (isActivePeer) 16 else 25) * density).toInt()
        binding.btnConnect.setText(
            when {
                isDifferentPeerSelected -> R.string.switch_peer_action
                client.status == VpnStatus.DISCONNECTED -> R.string.connect_action
                client.status == VpnStatus.CONNECTING -> R.string.status_connecting
                client.status == VpnStatus.FAILOVER -> R.string.status_failover
                else -> R.string.disconnect_action
            }
        )
    }

    private fun showPeerDetailsSheet(peer: PeerNode) {
        val dialog = BottomSheetDialog(requireContext())
        val sb = SheetPeerDetailsBinding.inflate(layoutInflater)
        dialog.setContentView(sb.root)

        sb.txtSheetFlag.text = peer.flagEmoji
        sb.txtSheetName.text = peer.name
        val role = getString(if (peer.isPublic) R.string.peer_badge_public else R.string.peer_badge_friend)
        val status = getString(if (peer.online && peer.exitReady) R.string.peer_status_online else R.string.peer_status_offline)
        sb.txtSheetSub.text = "${peer.countryDisplayName} • $role • $status"

        sb.txtSheetQuality.text = getString(R.string.peer_quality_badge, peer.qualityPct)
        sb.txtSheetQuality.setTextColor(qualityColor(peer.qualityPct))

        sb.txtSheetRank.setText(peer.seederRank.titleRes)
        sb.txtSheetLikes.text = peer.thanksCount.toString()

        sb.sheetBarChart.setBars(peer.stats.bars)
        sb.sheetBarChart.onBarFocused = { bar ->
            sb.txtSheetChartHint.text = if (bar == null) {
                getString(R.string.chart_hint_peer)
            } else {
                getString(
                    R.string.chart_bar_detail,
                    bar.qualityPct,
                    TrafficFormatter.formatSpeedKbps(bar.speedKbps),
                    TrafficFormatter.formatBytes(bar.bytes),
                )
            }
        }
        sb.txtSheetSpeed.text = TrafficFormatter.formatSpeedKbps(peer.stats.recentSpeedKbps)
        sb.txtSheetPing.text = if (peer.stats.medianRttMs > 0) "${peer.stats.medianRttMs} ms" else "—"
        sb.txtSheetTraffic.text = TrafficFormatter.formatBytes(peer.stats.totalBytesAll)

        val client = engine.clientState.value
        val isConnected = client.status != VpnStatus.DISCONNECTED
        val isDifferent = isConnected && peer.peerId != client.activePeer?.peerId
        sb.btnSheetConnect.setText(
            when {
                isDifferent -> R.string.switch_peer_action
                client.status == VpnStatus.DISCONNECTED -> R.string.connect_action
                client.status == VpnStatus.CONNECTING -> R.string.status_connecting
                client.status == VpnStatus.FAILOVER -> R.string.status_failover
                else -> R.string.disconnect_action
            }
        )
        sb.btnSheetConnect.setOnClickListener { btn ->
            performConnectAction(btn)
            dialog.dismiss()
        }
        sb.btnSheetThanks.setOnClickListener { btn ->
            Haptics.confirm(btn)
            engine.sendThanksToActivePeer()
            dialog.dismiss()
        }

        dialog.show()
    }

    private fun renderCountryChips(
        options: List<CountryFilterOption>,
        totalPeers: Int,
        activeCountry: String?,
    ) {
        val group = binding.chipGroupCountries
        val needRebuild = options != lastCountryOptions || totalPeers != lastTotalPeersForChips
        if (needRebuild) {
            lastCountryOptions = options
            lastTotalPeersForChips = totalPeers
            suppressChipListener = true
            group.removeAllViews()

            group.addView(
                createCountryChip(
                    tagCode = null,
                    label = "🌐 ${getString(R.string.peers_filter_all)} · $totalPeers",
                    checked = activeCountry == null,
                )
            )

            for (opt in options) {
                val label = if (opt.count > 1) {
                    "${opt.flagEmoji} ${opt.displayName} · ${opt.count}"
                } else {
                    "${opt.flagEmoji} ${opt.displayName}"
                }
                group.addView(
                    createCountryChip(
                        tagCode = opt.countryCode,
                        label = label,
                        checked = activeCountry == opt.countryCode,
                    )
                )
            }
            suppressChipListener = false
            return
        }

        suppressChipListener = true
        for (i in 0 until group.childCount) {
            val chip = group.getChildAt(i) as? Chip ?: continue
            val chipCode = chip.tag as? String
            val shouldCheck = chipCode == activeCountry
            if (chip.isChecked != shouldCheck) {
                chip.isChecked = shouldCheck
            }
        }
        suppressChipListener = false
    }

    private fun createCountryChip(tagCode: String?, label: String, checked: Boolean): Chip {
        val ctx = requireContext()
        val density = resources.displayMetrics.density
        val surfaceBg = MaterialColors.getColor(binding.chipGroupCountries, com.google.android.material.R.attr.colorSurfaceContainer, 0xFF1D2024.toInt())
        val checkedBg = MaterialColors.getColor(binding.chipGroupCountries, com.google.android.material.R.attr.colorSecondaryContainer, 0xFF384956.toInt())
        val textNormal = MaterialColors.getColor(binding.chipGroupCountries, com.google.android.material.R.attr.colorOnSurfaceVariant, 0xFFC3C7CF.toInt())
        val textChecked = MaterialColors.getColor(binding.chipGroupCountries, com.google.android.material.R.attr.colorOnSecondaryContainer, 0xFFD3E5F5.toInt())
        val strokeNormal = MaterialColors.getColor(binding.chipGroupCountries, com.google.android.material.R.attr.colorOutlineVariant, 0xFF43474E.toInt())

        val states = arrayOf(
            intArrayOf(android.R.attr.state_checked),
            intArrayOf(),
        )
        return Chip(ctx).apply {
            id = View.generateViewId()
            tag = tagCode
            text = label
            isCheckable = true
            isCheckedIconVisible = false
            isCloseIconVisible = false
            isChecked = checked
            setEnsureMinTouchTargetSize(false)
            chipMinHeight = 36f * density
            shapeAppearanceModel = ShapeAppearanceModel.builder()
                .setAllCornerSizes(18f * density)
                .build()
            chipStartPadding = 11f * density
            chipEndPadding = 11f * density
            textStartPadding = 0f
            textEndPadding = 0f
            chipBackgroundColor = ColorStateList(states, intArrayOf(checkedBg, surfaceBg))
            setTextColor(ColorStateList(states, intArrayOf(textChecked, textNormal)))
            chipStrokeWidth = 1f * density
            chipStrokeColor = ColorStateList(states, intArrayOf(checkedBg, strokeNormal))
            setOnClickListener {
                if (suppressChipListener) return@setOnClickListener
                Haptics.tick(this)
                selectedCountry.value = tagCode
                if (tagCode == null) {
                    binding.worldMapView.resetView()
                } else {
                    engine.peers.value.firstOrNull { it.countryCode == tagCode }?.let { match ->
                        binding.worldMapView.focusOnPeer(match, 2.2f)
                    }
                }
            }
        }
    }

    private fun qualityColor(pct: Int): Int = ContextCompat.getColor(
        requireContext(),
        when {
            pct >= 80 -> R.color.quality_high
            pct >= 50 -> R.color.quality_medium
            else -> R.color.quality_low
        },
    )

    override fun onDestroyView() {
        lastCountryOptions = emptyList()
        lastTotalPeersForChips = -1
        _binding = null
        super.onDestroyView()
    }

    private data class CoreUiState(
        val peers: List<PeerNode>,
        val selectedId: String?,
        val client: ClientConnectionState,
        val seed: SeedState,
        val ownCountry: String,
    )

    private data class ConnectUiState(
        val core: CoreUiState,
        val query: String,
        val countryFilter: String?,
    )
}
