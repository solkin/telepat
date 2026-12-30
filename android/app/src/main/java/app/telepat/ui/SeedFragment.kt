package app.telepat.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.PowerManager
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import app.telepat.R
import app.telepat.TelepatApplication
import app.telepat.data.AppSettingsSnapshot
import app.telepat.data.ConnectedClientInfo
import app.telepat.data.CountryDirectory
import app.telepat.data.DailyShareStat
import app.telepat.data.DailyShareStats
import app.telepat.data.SeedPolicy
import app.telepat.data.SeedState
import app.telepat.data.SeederRank
import app.telepat.data.ThanksRecord
import app.telepat.databinding.FragmentSeedBinding
import app.telepat.databinding.ItemConnectedClientRowBinding
import app.telepat.databinding.ItemThanksRowBinding
import app.telepat.databinding.SheetThanksHistoryBinding
import app.telepat.net.CoordLinkState
import app.telepat.service.TrafficFormatter
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.color.MaterialColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

class SeedFragment : Fragment() {

    private var _binding: FragmentSeedBinding? = null
    private val binding get() = _binding!!

    private val app by lazy { requireActivity().application as TelepatApplication }
    private var suppressControls = false
    private var settingsLoaded = false
    private var lastThanksRendered = -1L
    private var latestSettings = AppSettingsSnapshot()
    private var latestThanksTotal = 0L
    private var advancedExpanded = false
    private var selectedClientPeerId: String? = null
    private var latestUi: SeedUiState? = null
    private var renderedClientIds: List<String> = emptyList()
    private val renderedClientRows = mutableListOf<ItemConnectedClientRowBinding>()

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View {
        _binding = FragmentSeedBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        binding.btnSeedSettings.setOnClickListener {
            Haptics.select(it)
            (activity as? MainActivity)?.openSettings()
        }

        binding.btnTuneLimits.setOnClickListener {
            Haptics.select(it)
            (activity as? MainActivity)?.openSettings()
        }

        binding.headerAdvancedCut.setOnClickListener {
            Haptics.tick(it)
            advancedExpanded = !advancedExpanded
            binding.advancedCutContent.visibility = if (advancedExpanded) View.VISIBLE else View.GONE
            binding.imgAdvancedChevron.animate()
                .rotation(if (advancedExpanded) 270f else 90f)
                .setDuration(180L)
                .start()
        }

        binding.cardThanks.setOnClickListener {
            Haptics.select(it)
            showThanksHistorySheet()
        }

        binding.dailyHeatmap.onDaySelected = { date, stat ->
            renderSelectedDayDetail(date, stat)
        }

        binding.incomingMap.onClientSelected = { peerId ->
            selectedClientPeerId = peerId
            latestUi?.let { ui ->
                binding.incomingMap.setData(ui.ownCountry, ui.seed.connectedClients, selectedClientPeerId)
                renderConnectedClients(ui.seed.connectedClients)
            }
        }

        binding.switchSeed.setOnCheckedChangeListener { btn, isChecked ->
            if (suppressControls || !settingsLoaded) return@setOnCheckedChangeListener
            Haptics.toggle(btn, isChecked)
            (activity as? MainActivity)?.requestSetSeeding(isChecked)
        }

        binding.toggleAudience.addOnButtonCheckedListener { group, checkedId, isChecked ->
            if (suppressControls || !settingsLoaded || !isChecked) return@addOnButtonCheckedListener
            val wantPublic = checkedId == R.id.btnAudienceAll
            if (wantPublic == latestSettings.limits.publicExit) return@addOnButtonCheckedListener
            if (wantPublic && !latestSettings.sharingAudienceChosen) {
                Haptics.select(group)
                showSwitchToPublicDialog()
            } else {
                Haptics.select(group)
                lifecycleScope.launch { app.prefs.setSharingAudience(wantPublic) }
            }
        }

        binding.btnSeedPauseAction.setOnClickListener { btn ->
            val seed = app.engine.seedState.value
            val coordState = app.engine.coordLinkState.value
            val coordOffline = seed.pauseReason == null &&
                (coordState == CoordLinkState.OFFLINE || coordState == CoordLinkState.AUTH_ERROR)
            when {
                coordOffline -> {
                    Haptics.select(btn)
                    app.engine.forceReconnectCoordinator()
                }
                seed.pauseReason == SeedPolicy.PAUSE_WIFI_ONLY -> {
                    Haptics.confirm(btn)
                    lifecycleScope.launch { app.prefs.updateLimits { it.copy(wifiOnly = false) } }
                }
                seed.pauseReason == SeedPolicy.PAUSE_CHARGING_ONLY -> {
                    Haptics.confirm(btn)
                    lifecycleScope.launch { app.prefs.updateLimits { it.copy(chargingOnly = false) } }
                }
                seed.pauseReason == SeedPolicy.PAUSE_FOREIGN_VPN -> {
                    Haptics.confirm(btn)
                    lifecycleScope.launch { app.prefs.updateLimits { it.copy(pauseOnForeignVpn = false) } }
                }
                else -> {
                    Haptics.select(btn)
                    (activity as? MainActivity)?.openSettings()
                }
            }
        }

        binding.btnSeedShareInvite.setOnClickListener { btn ->
            Haptics.confirm(btn)
            shareMutualInvite()
        }

        binding.btnSeedSwitchPublic.setOnClickListener { btn ->
            Haptics.select(btn)
            if (!latestSettings.sharingAudienceChosen) {
                showSwitchToPublicDialog()
            } else {
                lifecycleScope.launch { app.prefs.setSharingAudience(true) }
            }
        }

        binding.btnSeedBatteryOpt.setOnClickListener {
            Haptics.select(it)
            (activity as? MainActivity)?.requestIgnoreBatteryOptimizations()
        }

        binding.seedBarChart.onBarFocused = { bar ->
            binding.txtSeedChartTitle.text = if (bar == null) {
                getString(R.string.seed_chart_title)
            } else {
                getString(
                    R.string.chart_bar_detail,
                    bar.qualityPct,
                    TrafficFormatter.formatSpeedKbps(bar.speedKbps),
                    TrafficFormatter.formatBytes(bar.bytes),
                )
            }
        }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                combine(
                    app.engine.seedState,
                    app.prefs.settings,
                    app.engine.coordLinkState,
                    app.engine.observedCountry,
                ) { seed, settings, coordState, ownCountry ->
                    SeedUiState(seed, settings, coordState, ownCountry)
                }.collect { ui ->
                    latestSettings = ui.settings
                    latestThanksTotal = ui.seed.thanksCount
                    latestUi = ui
                    renderSeed(ui)
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshBatteryOptBanner(app.engine.seedState.value.enabled)
    }

    private fun shareMutualInvite() {
        lifecycleScope.launch {
            val uri = app.engine.createFriendInviteUri() ?: return@launch
            val ctx = context ?: return@launch
            val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("Telepat Invite", uri))
            val text = getString(R.string.share_invite_message, uri)
            val share = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_TEXT, text)
            }
            runCatching {
                startActivity(Intent.createChooser(share, getString(R.string.seed_share_invite_chooser)))
            }.onFailure {
                (activity as? MainActivity)?.showToast(getString(R.string.copied_to_clipboard))
            }
        }
    }

    private fun showSwitchToPublicDialog() {
        var confirmed = false
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.dialog_public_exit_title)
            .setMessage(R.string.dialog_public_exit_body)
            .setNegativeButton(R.string.dialog_cancel, null)
            .setPositiveButton(R.string.dialog_public_exit_enable) { _, _ ->
                confirmed = true
                Haptics.confirm(binding.root)
                lifecycleScope.launch { app.prefs.setSharingAudience(true) }
            }
            .setOnDismissListener {
                if (!confirmed && _binding != null) {
                    suppressControls = true
                    binding.toggleAudience.check(R.id.btnAudienceFriends)
                    suppressControls = false
                }
            }
            .show()
    }

    private fun showThanksHistorySheet() {
        val dialog = BottomSheetDialog(requireContext())
        val sb = SheetThanksHistoryBinding.inflate(layoutInflater)
        dialog.setContentView(sb.root)

        val total = maxOf(latestThanksTotal, latestSettings.thanksHistory.size.toLong())
        sb.txtThanksSheetTitle.text = getString(R.string.thanks_sheet_title, total)

        val records = latestSettings.thanksHistory
        sb.thanksListContainer.removeAllViews()

        if (records.isEmpty() && total == 0L) {
            sb.txtThanksEmpty.visibility = View.VISIBLE
            sb.txtThanksOlder.visibility = View.GONE
        } else {
            sb.txtThanksEmpty.visibility = View.GONE
            val inflater = LayoutInflater.from(requireContext())
            val nowSec = System.currentTimeMillis() / 1000L
            for (rec in records) {
                val row = ItemThanksRowBinding.inflate(inflater, sb.thanksListContainer, false)
                row.txtThankerFlag.text = rec.flagEmoji
                val hasCountry = rec.fromCountry.length == 2 && !rec.fromCountry.equals("ZZ", ignoreCase = true)
                row.txtThankerName.text = when {
                    rec.fromName.isNotBlank() -> rec.fromName
                    hasCountry -> getString(R.string.thanks_member_from_country, rec.countryDisplayName)
                    else -> getString(R.string.thanks_member_anonymous)
                }
                val whenStr = formatRelativeTime(nowSec, rec.tsSec)
                row.txtThankerMeta.text = if (rec.fromName.isNotBlank() && hasCountry) {
                    "${rec.countryDisplayName} • $whenStr"
                } else {
                    whenStr
                }
                sb.thanksListContainer.addView(row.root)
            }
            val olderCount = (total - records.size).coerceAtLeast(0L)
            if (olderCount > 0L) {
                sb.txtThanksOlder.visibility = View.VISIBLE
                sb.txtThanksOlder.text = getString(R.string.thanks_sheet_older, olderCount)
            } else {
                sb.txtThanksOlder.visibility = View.GONE
            }
        }

        dialog.show()
    }

    private fun renderSelectedDayDetail(date: LocalDate, stat: DailyShareStat?) {
        val b = _binding ?: return
        val today = LocalDate.now()
        val locale = Locale.getDefault()
        val dateLabel = when (date) {
            today -> getString(R.string.heatmap_today)
            today.minusDays(1) -> getString(R.string.heatmap_yesterday)
            else -> date.format(DateTimeFormatter.ofPattern("d MMM", locale))
        }
        if (stat == null || !stat.isActive) {
            b.txtHeatmapDetail.text = getString(R.string.heatmap_day_empty, dateLabel)
            return
        }
        val trafficStr = TrafficFormatter.formatBytes(stat.bytes)
        b.txtHeatmapDetail.text = if (stat.peopleCount > 0) {
            val peopleStr = resources.getQuantityString(
                R.plurals.people_helped_dative,
                stat.peopleCount,
                stat.peopleCount,
            )
            getString(R.string.heatmap_day_full, dateLabel, peopleStr, trafficStr)
        } else {
            getString(R.string.heatmap_day_bytes_only, dateLabel, trafficStr)
        }
    }

    private fun renderSeed(ui: SeedUiState) {
        val seed = ui.seed
        val settings = ui.settings
        val coordState = ui.coordState
        val limits = settings.limits
        val ownFlag = CountryDirectory.flagFor(ui.ownCountry)

        suppressControls = true
        binding.switchSeed.isChecked = seed.enabled
        binding.toggleAudience.check(if (limits.publicExit) R.id.btnAudienceAll else R.id.btnAudienceFriends)
        suppressControls = false
        settingsLoaded = true

        val noFriendsWarning = seed.enabled && !limits.publicExit && settings.trustedPeers.isEmpty()
        binding.cardNoFriendsSeed.visibility = if (noFriendsWarning) View.VISIBLE else View.GONE

        val coordOfflinePause = seed.enabled && seed.pauseReason == null &&
            (coordState == CoordLinkState.OFFLINE || coordState == CoordLinkState.AUTH_ERROR)
        val isPaused = seed.enabled && !noFriendsWarning && (!seed.active || coordOfflinePause)
        val isActivelySeeding = seed.enabled && seed.active && !noFriendsWarning && !coordOfflinePause

        // Expressive Hero Card color transition
        val heroBgAttr = if (isActivelySeeding) {
            com.google.android.material.R.attr.colorTertiaryContainer
        } else {
            com.google.android.material.R.attr.colorSurfaceContainerHigh
        }
        val heroTitleAttr = if (isActivelySeeding) {
            com.google.android.material.R.attr.colorOnTertiaryContainer
        } else {
            com.google.android.material.R.attr.colorOnSurface
        }
        val heroSubAttr = if (isActivelySeeding) {
            com.google.android.material.R.attr.colorOnTertiaryContainer
        } else {
            com.google.android.material.R.attr.colorOnSurfaceVariant
        }
        binding.cardSeedHero.setCardBackgroundColor(MaterialColors.getColor(binding.cardSeedHero, heroBgAttr, 0xFF282A2F.toInt()))
        binding.txtSeedHeroTitle.setTextColor(MaterialColors.getColor(binding.txtSeedHeroTitle, heroTitleAttr, 0xFF191C20.toInt()))
        binding.txtSeedHeroSub.setTextColor(MaterialColors.getColor(binding.txtSeedHeroSub, heroSubAttr, 0xFF43474E.toInt()))

        if (isPaused) {
            binding.cardSeedHero.strokeWidth = (1.5f * resources.displayMetrics.density).toInt().coerceAtLeast(1)
            binding.cardSeedHero.strokeColor = ContextCompat.getColor(requireContext(), R.color.seed_pause_stroke)
        } else {
            binding.cardSeedHero.strokeWidth = 0
        }

        binding.txtSeedHeroTitle.setText(
            when {
                !seed.enabled -> R.string.seed_title_off
                isPaused -> R.string.seed_title_paused
                else -> R.string.seed_title_on
            }
        )
        binding.txtSeedHeroSub.text = when {
            !seed.enabled -> getString(R.string.seed_subtitle_off)
            noFriendsWarning -> getString(R.string.seed_subtitle_on_friends_zero)
            isPaused -> getString(R.string.seed_subtitle_paused)
            else -> {
                val base = if (limits.publicExit) {
                    getString(R.string.seed_subtitle_on_public, ownFlag)
                } else {
                    getString(R.string.seed_subtitle_on, settings.trustedPeers.size)
                }
                if (seed.overForeignVpn) "$base ${getString(R.string.seed_subtitle_over_vpn_suffix)}" else base
            }
        }

        // Protection summary inside the collapsible "Advanced" cut header
        binding.txtSafetySummary.text = if (limits.isSpeedUnlimited) {
            getString(R.string.seed_safety_summary_unlimited, limits.minBatteryPct)
        } else {
            getString(
                R.string.seed_safety_summary,
                getString(R.string.settings_speed_value_mbps, limits.speedLimitMbps),
                limits.minBatteryPct,
            )
        }

        val volText = if (limits.isVolumeUnlimited) {
            getString(R.string.settings_volume_unlimited)
        } else if (limits.dailyVolumeLimitMb >= 1024L) {
            getString(R.string.settings_volume_gb, (limits.dailyVolumeLimitMb / 1024L).toInt())
        } else {
            getString(R.string.settings_volume_mb, limits.dailyVolumeLimitMb.toInt())
        }

        // Contextual pause banner with 1-tap direct fixes
        if (isPaused) {
            binding.cardSeedPauseBanner.visibility = View.VISIBLE
            when {
                seed.pauseReason == SeedPolicy.PAUSE_FOREIGN_VPN -> {
                    binding.txtSeedPauseTitle.setText(R.string.seed_pause_foreign_vpn)
                    binding.txtSeedPauseDetail.setText(R.string.seed_pause_foreign_vpn_detail)
                    binding.btnSeedPauseAction.setText(R.string.seed_pause_action_allow_vpn)
                }
                seed.pauseReason == SeedPolicy.PAUSE_WIFI_ONLY -> {
                    binding.txtSeedPauseTitle.setText(R.string.seed_pause_wifi_only)
                    binding.txtSeedPauseDetail.setText(R.string.seed_pause_wifi_only_detail)
                    binding.btnSeedPauseAction.setText(R.string.seed_pause_action_allow_mobile)
                }
                seed.pauseReason == SeedPolicy.PAUSE_CHARGING_ONLY -> {
                    binding.txtSeedPauseTitle.setText(R.string.seed_pause_charging_only)
                    binding.txtSeedPauseDetail.setText(R.string.seed_pause_charging_only_detail)
                    binding.btnSeedPauseAction.setText(R.string.seed_pause_action_allow_battery)
                }
                seed.pauseReason == SeedPolicy.PAUSE_LOW_BATTERY -> {
                    binding.txtSeedPauseTitle.setText(R.string.seed_pause_low_battery)
                    binding.txtSeedPauseDetail.text = getString(
                        R.string.seed_pause_low_battery_detail,
                        seed.batteryPct,
                        limits.minBatteryPct,
                    )
                    binding.btnSeedPauseAction.setText(R.string.seed_pause_action_settings)
                }
                seed.pauseReason == SeedPolicy.PAUSE_VOLUME_LIMIT -> {
                    binding.txtSeedPauseTitle.setText(R.string.seed_pause_volume_limit)
                    binding.txtSeedPauseDetail.text = getString(R.string.seed_pause_volume_limit_detail, volText)
                    binding.btnSeedPauseAction.setText(R.string.seed_pause_action_settings)
                }
                else -> {
                    binding.txtSeedPauseTitle.setText(R.string.seed_pause_coord_offline)
                    binding.txtSeedPauseDetail.setText(R.string.seed_pause_coord_offline_detail)
                    binding.btnSeedPauseAction.setText(R.string.seed_pause_action_reconnect)
                }
            }
        } else {
            binding.cardSeedPauseBanner.visibility = View.GONE
        }

        refreshBatteryOptBanner(seed.enabled)

        val hasPriorImpact = seed.lifetimeSeededBytes > 0L || seed.thanksCount > 0L || settings.dailyShareHistory.isNotEmpty()
        binding.cardWhyShare.visibility = if (!seed.enabled && !hasPriorImpact) View.VISIBLE else View.GONE

        // Live connected clients card + auto-zooming incoming mini-map (when actively sharing)
        if (isActivelySeeding) {
            binding.cardConnectedClients.visibility = View.VISIBLE
            val clients = seed.connectedClients
            if (selectedClientPeerId != null && clients.none { it.peerId == selectedClientPeerId }) {
                selectedClientPeerId = null
            }

            if (clients.isNotEmpty()) {
                binding.txtConnectedCount.visibility = View.VISIBLE
                binding.txtConnectedCount.text = clients.size.toString()
                binding.layoutMapSpeedLive.visibility = View.VISIBLE
                binding.txtMapWaiting.visibility = View.GONE
                binding.txtMapRxSpeed.text = TrafficFormatter.formatSpeedBps(seed.rxSpeedBps)
                binding.txtMapTxSpeed.text = TrafficFormatter.formatSpeedBps(seed.txSpeedBps)
            } else {
                binding.txtConnectedCount.visibility = View.GONE
                binding.layoutMapSpeedLive.visibility = View.GONE
                binding.txtMapWaiting.visibility = View.VISIBLE
                val hasOwnCountry = ui.ownCountry.length == 2 && !ui.ownCountry.equals("ZZ", ignoreCase = true)
                binding.txtMapWaiting.text = if (hasOwnCountry) {
                    getString(R.string.seed_map_waiting_pill, ownFlag)
                } else {
                    getString(R.string.seed_waiting_clients)
                }
            }

            binding.incomingMap.setData(ui.ownCountry, clients, selectedClientPeerId)
            renderConnectedClients(clients)
        } else {
            binding.cardConnectedClients.visibility = View.GONE
            binding.connectedClientsContainer.removeAllViews()
            renderedClientIds = emptyList()
            renderedClientRows.clear()
            selectedClientPeerId = null
        }

        // Gamification: Level + Clickable Thanks counter
        val (rank, progress) = SeederRank.forStats(seed.lifetimeSeededBytes, seed.thanksCount)
        binding.txtRankName.setText(rank.titleRes)
        binding.progressRank.setProgressCompat(progress, true)
        binding.txtRankProgress.text = if (rank.nextScorePoints == null) {
            getString(R.string.seed_rank_max)
        } else {
            getString(R.string.seed_rank_progress, progress)
        }

        binding.txtThanksCount.text = seed.thanksCount.toString()
        if (lastThanksRendered >= 0 && seed.thanksCount > lastThanksRendered) {
            binding.imgThanksHeart.animate().scaleX(1.35f).scaleY(1.35f).setDuration(140L).withEndAction {
                binding.imgThanksHeart.animate().scaleX(1f).scaleY(1f).setDuration(200L).start()
            }.start()
        }
        lastThanksRendered = seed.thanksCount

        // Human numbers: total people helped + total shared volume
        val peopleHelped = maxOf(
            DailyShareStats.totalPeopleHelped(settings.dailyShareHistory),
            seed.connectedFriends,
        )
        binding.txtPeopleHelpedTotal.text = peopleHelped.toString()
        binding.txtSeedLifetimeBytes.text = TrafficFormatter.formatBytes(seed.lifetimeSeededBytes)

        // Daily GitHub-style heatmap + streak badge
        val today = LocalDate.now()
        binding.dailyHeatmap.setData(settings.dailyShareHistory, today)
        val streak = DailyShareStats.computeStreak(settings.dailyShareHistory, today)
        if (streak > 0) {
            binding.txtStreakPill.visibility = View.VISIBLE
            binding.txtStreakPill.text = resources.getQuantityString(R.plurals.heatmap_streak_days, streak, streak)
        } else {
            binding.txtStreakPill.visibility = View.GONE
        }

        // Advanced collapsible section details
        binding.txtSeedSessionBytes.text = TrafficFormatter.formatBytes(seed.sessionSeededBytes)
        binding.txtSeedSpeedDetail.text = TrafficFormatter.formatSpeedBps(seed.currentSpeedBps)
        binding.seedBarChart.setBars(seed.bars)
    }

    private fun renderConnectedClients(clients: List<ConnectedClientInfo>) {
        val container = binding.connectedClientsContainer
        if (clients.isEmpty()) {
            if (renderedClientIds.isNotEmpty()) {
                container.removeAllViews()
                renderedClientIds = emptyList()
                renderedClientRows.clear()
            }
            container.visibility = View.GONE
            return
        }
        container.visibility = View.VISIBLE
        val nowSec = System.currentTimeMillis() / 1000L
        val selectedStrokeColor = MaterialColors.getColor(
            container,
            androidx.appcompat.R.attr.colorPrimary,
            0xFF0061A4.toInt(),
        )
        val selectedStrokePx = (1.5f * resources.displayMetrics.density).toInt().coerceAtLeast(1)

        val nextIds = clients.map { it.peerId }
        if (nextIds != renderedClientIds || renderedClientRows.size != clients.size) {
            container.removeAllViews()
            renderedClientRows.clear()
            val inflater = LayoutInflater.from(requireContext())
            for (client in clients) {
                val row = ItemConnectedClientRowBinding.inflate(inflater, container, false)
                val peerId = client.peerId
                row.root.setOnClickListener { v ->
                    Haptics.tick(v)
                    selectedClientPeerId = if (selectedClientPeerId == peerId) null else peerId
                    latestUi?.let { ui ->
                        binding.incomingMap.setData(ui.ownCountry, ui.seed.connectedClients, selectedClientPeerId)
                        renderConnectedClients(ui.seed.connectedClients)
                    }
                }
                renderedClientRows.add(row)
                container.addView(row.root)
            }
            renderedClientIds = nextIds
        }

        for (i in clients.indices) {
            val client = clients[i]
            val row = renderedClientRows[i]
            val isSelected = client.peerId == selectedClientPeerId
            row.txtClientFlag.text = client.flagEmoji
            row.txtClientName.text = client.displayName.ifBlank {
                getString(R.string.client_guest_fallback, client.peerId.take(4))
            }
            val roleLabel = getString(
                if (client.isPublic) R.string.client_role_public else R.string.client_role_trusted
            )
            val duration = formatConnectedDuration(nowSec, client.connectedAtSec)
            row.txtClientMeta.text = if (client.countryCode.equals("ZZ", ignoreCase = true)) {
                "$roleLabel • $duration"
            } else {
                "${client.countryDisplayName} • $roleLabel • $duration"
            }
            row.txtClientTraffic.text = TrafficFormatter.formatBytes(client.bytes)
            row.root.strokeWidth = if (isSelected) selectedStrokePx else 0
            row.root.strokeColor = selectedStrokeColor
        }
    }

    private fun formatConnectedDuration(nowSec: Long, connectedAtSec: Long): String {
        if (connectedAtSec <= 0L) return getString(R.string.client_duration_now)
        val elapsedMin = ((nowSec - connectedAtSec) / 60L).coerceAtLeast(0L)
        return when {
            elapsedMin < 1L -> getString(R.string.client_duration_now)
            elapsedMin < 60L -> getString(R.string.client_duration_min, elapsedMin.toInt())
            else -> getString(R.string.client_duration_hr, (elapsedMin / 60L).toInt(), (elapsedMin % 60L).toInt())
        }
    }

    private fun formatRelativeTime(nowSec: Long, tsSec: Long): String {
        val diffMin = ((nowSec - tsSec) / 60L).coerceAtLeast(0L)
        return when {
            diffMin < 1L -> getString(R.string.client_duration_now)
            diffMin < 60L -> getString(R.string.thanks_time_min_ago, diffMin.toInt())
            diffMin < 24L * 60L -> getString(R.string.thanks_time_hr_ago, (diffMin / 60L).toInt())
            else -> {
                val date = Instant.ofEpochSecond(tsSec).atZone(ZoneId.systemDefault()).toLocalDate()
                date.format(DateTimeFormatter.ofPattern("d MMM", Locale.getDefault()))
            }
        }
    }

    private fun refreshBatteryOptBanner(seedEnabled: Boolean) {
        val b = _binding ?: return
        val pm = requireContext().getSystemService(Context.POWER_SERVICE) as PowerManager
        val needsExemption = seedEnabled && !pm.isIgnoringBatteryOptimizations(requireContext().packageName)
        b.cardBatteryOptBanner.visibility = if (needsExemption) View.VISIBLE else View.GONE
    }

    override fun onDestroyView() {
        settingsLoaded = false
        latestUi = null
        renderedClientIds = emptyList()
        renderedClientRows.clear()
        _binding = null
        super.onDestroyView()
    }

    private data class SeedUiState(
        val seed: SeedState,
        val settings: AppSettingsSnapshot,
        val coordState: CoordLinkState,
        val ownCountry: String,
    )
}
