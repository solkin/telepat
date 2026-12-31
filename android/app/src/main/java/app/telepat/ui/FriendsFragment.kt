package app.telepat.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.PopupMenu
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import app.telepat.R
import app.telepat.TelepatApplication
import app.telepat.crypto.TelepatCrypto
import app.telepat.data.AppSettingsSnapshot
import app.telepat.data.CountryDirectory
import app.telepat.data.PeerNode
import app.telepat.data.TrustedPeer
import app.telepat.databinding.DialogAddPeerBinding
import app.telepat.databinding.DialogProfileBinding
import app.telepat.databinding.FragmentFriendsBinding
import app.telepat.databinding.ItemFriendRowBinding
import app.telepat.service.ImportFriendResult
import com.google.android.material.color.MaterialColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

class FriendsFragment : Fragment() {

    private var _binding: FragmentFriendsBinding? = null
    private val binding get() = _binding!!

    private val app by lazy { requireActivity().application as TelepatApplication }
    private var latestSettings = AppSettingsSnapshot()

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View {
        _binding = FragmentFriendsBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        binding.btnFriendsSettings.setOnClickListener {
            Haptics.select(it)
            (activity as? MainActivity)?.openSettings()
        }

        binding.cardProfile.setOnClickListener {
            Haptics.select(it)
            showProfileDialog()
        }

        binding.btnInviteFriend.setOnClickListener { btn ->
            Haptics.confirm(btn)
            shareMutualInvite()
        }

        binding.btnPasteFriend.setOnClickListener {
            Haptics.select(it)
            showAddFriendDialog()
        }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                combine(
                    app.prefs.settings,
                    app.engine.peers,
                    app.engine.observedCountry,
                ) { settings, peers, ownCountry ->
                    Triple(settings, peers, ownCountry)
                }.collect { (settings, peers, ownCountry) ->
                    latestSettings = settings
                    renderFriends(settings, peers, ownCountry)
                }
            }
        }
    }

    private fun readClipboardInviteOnUserAction(): String? {
        val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val text = runCatching {
            cm?.primaryClip?.getItemAt(0)?.coerceToText(requireContext())?.toString()
        }.getOrNull().orEmpty()
        val parsed = TelepatCrypto.parsePeerInviteUri(text) ?: return null
        val selfId = app.engine.identity.value?.peerId
        return if (parsed.peerId != selfId) text else null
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

    private fun importFriend(raw: String) {
        lifecycleScope.launch {
            when (val res = app.engine.importFriendInviteUri(raw)) {
                is ImportFriendResult.Added -> {
                    Haptics.confirm(binding.root)
                    val msg = if (res.isMutual) {
                        getString(R.string.friends_added_mutual_toast, res.name)
                    } else {
                        getString(R.string.dialog_add_peer_added, res.name)
                    }
                    (activity as? MainActivity)?.showToast(msg)
                }
                ImportFriendResult.SelfInvite -> {
                    Haptics.reject(binding.root)
                    (activity as? MainActivity)?.showToast(getString(R.string.friends_self_invite_error))
                }
                ImportFriendResult.InvalidUri -> {
                    Haptics.reject(binding.root)
                    (activity as? MainActivity)?.showToast(getString(R.string.dialog_add_peer_invalid))
                }
            }
        }
    }

    private fun renderFriends(
        settings: AppSettingsSnapshot,
        livePeers: List<PeerNode>,
        ownCountry: String,
    ) {
        binding.txtOwnFlag.text = CountryDirectory.flagFor(ownCountry)
        binding.txtOwnName.text = settings.deviceName

        val trusted = settings.trustedPeers
        val liveById = livePeers.associateBy { it.peerId }

        if (trusted.isEmpty()) {
            binding.txtFriendsHeader.visibility = View.GONE
            binding.friendsListContainer.removeAllViews()
            binding.cardFriendsEmpty.visibility = View.VISIBLE
            return
        }

        binding.cardFriendsEmpty.visibility = View.GONE
        binding.txtFriendsHeader.visibility = View.VISIBLE
        binding.txtFriendsHeader.text = getString(R.string.friends_list_header, trusted.size)

        val container = binding.friendsListContainer
        container.removeAllViews()
        val inflater = LayoutInflater.from(requireContext())

        val sorted = trusted.sortedWith(
            compareByDescending<TrustedPeer> { liveById[it.peerId]?.isConnectable == true }
                .thenByDescending { liveById[it.peerId]?.online == true }
                .thenBy { it.name.lowercase() }
        )

        for (friend in sorted) {
            val row = ItemFriendRowBinding.inflate(inflater, container, false)
            val live = liveById[friend.peerId]
            val isConnectable = live?.isConnectable == true
            val isPendingPair = friend.peerId in settings.pendingPairTokens

            row.txtFriendFlag.text = if (isConnectable) live.flagEmoji else "👤"
            row.txtFriendName.text = friend.name

            val statusText: String
            val statusColor: Int
            when {
                isConnectable -> {
                    statusText = getString(R.string.friends_status_online_country, live.countryDisplayName)
                    statusColor = ContextCompat.getColor(requireContext(), R.color.quality_high)
                }
                live != null && live.online -> {
                    statusText = getString(R.string.peer_status_not_sharing)
                    statusColor = MaterialColors.getColor(row.txtFriendStatus, com.google.android.material.R.attr.colorOnSurfaceVariant, 0xFF888888.toInt())
                }
                isPendingPair -> {
                    statusText = getString(R.string.friends_status_pending)
                    statusColor = MaterialColors.getColor(row.txtFriendStatus, androidx.appcompat.R.attr.colorPrimary, 0xFF0061A4.toInt())
                }
                else -> {
                    statusText = getString(R.string.peer_status_offline)
                    statusColor = MaterialColors.getColor(row.txtFriendStatus, com.google.android.material.R.attr.colorOnSurfaceVariant, 0xFF888888.toInt())
                }
            }
            row.txtFriendStatus.text = statusText
            row.txtFriendStatus.setTextColor(statusColor)

            row.txtFriendName.alpha = if (isConnectable) 1f else 0.72f
            row.friendRowCard.isClickable = isConnectable
            row.friendRowCard.isFocusable = isConnectable
            if (isConnectable) {
                row.friendRowCard.setOnClickListener {
                    Haptics.select(it)
                    app.engine.selectPeer(friend.peerId)
                    (activity as? MainActivity)?.navigateToTab(R.id.nav_connect)
                }
            } else {
                row.friendRowCard.setOnClickListener(null)
            }

            row.btnFriendMore.setOnClickListener { anchor ->
                Haptics.tick(anchor)
                showFriendMenu(anchor, friend, isConnectable)
            }

            container.addView(row.root)
        }
    }

    private fun showFriendMenu(anchor: View, friend: TrustedPeer, isConnectable: Boolean) {
        val popup = PopupMenu(requireContext(), anchor)
        if (isConnectable) {
            popup.menu.add(0, 1, 0, R.string.friends_action_connect)
        }
        popup.menu.add(0, 2, 1, R.string.friends_action_rename)
        popup.menu.add(0, 3, 2, R.string.friends_action_remove)
        popup.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                1 -> {
                    if (app.engine.canConnectPeer(friend.peerId)) {
                        app.engine.selectPeer(friend.peerId)
                        (activity as? MainActivity)?.navigateToTab(R.id.nav_connect)
                    } else {
                        (activity as? MainActivity)?.showToast(getString(R.string.peer_offline_cannot_connect))
                    }
                    true
                }
                2 -> {
                    showRenameFriendDialog(friend)
                    true
                }
                3 -> {
                    showRemoveFriendDialog(friend)
                    true
                }
                else -> false
            }
        }
        popup.show()
    }

    private fun showProfileDialog() {
        val dlgBinding = DialogProfileBinding.inflate(layoutInflater)
        dlgBinding.inputProfileName.setText(latestSettings.deviceName)
        dlgBinding.inputProfileName.setSelection(dlgBinding.inputProfileName.text?.length ?: 0)
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.dialog_profile_title)
            .setView(dlgBinding.root)
            .setNegativeButton(R.string.dialog_cancel, null)
            .setPositiveButton(R.string.dialog_save) { _, _ ->
                val clean = dlgBinding.inputProfileName.text?.toString().orEmpty().trim()
                if (clean.isNotEmpty()) {
                    Haptics.confirm(binding.root)
                    lifecycleScope.launch { app.prefs.setDeviceName(clean) }
                    (activity as? MainActivity)?.showToast(getString(R.string.dialog_profile_saved))
                }
            }
            .show()
    }

    private fun showAddFriendDialog() {
        val dlgBinding = DialogAddPeerBinding.inflate(layoutInflater)
        // Only inspect clipboard on explicit user tap (avoids Android 12+ passive paste toast!).
        readClipboardInviteOnUserAction()?.let { found ->
            dlgBinding.inputPeerUri.setText(found)
            dlgBinding.inputPeerUri.setSelection(found.length)
        }
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.dialog_add_peer_title)
            .setView(dlgBinding.root)
            .setNegativeButton(R.string.dialog_cancel, null)
            .setPositiveButton(R.string.dialog_save) { _, _ ->
                val raw = dlgBinding.inputPeerUri.text?.toString().orEmpty()
                importFriend(raw)
            }
            .show()
    }

    private fun showRenameFriendDialog(friend: TrustedPeer) {
        val dlgBinding = DialogProfileBinding.inflate(layoutInflater)
        dlgBinding.inputProfileName.setText(friend.name)
        dlgBinding.inputProfileName.setSelection(friend.name.length)
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.dialog_rename_friend_title)
            .setView(dlgBinding.root)
            .setNegativeButton(R.string.dialog_cancel, null)
            .setPositiveButton(R.string.dialog_save) { _, _ ->
                val clean = dlgBinding.inputProfileName.text?.toString().orEmpty().trim()
                if (clean.isNotEmpty()) {
                    Haptics.confirm(binding.root)
                    lifecycleScope.launch { app.prefs.renameTrustedPeer(friend.peerId, clean) }
                }
            }
            .show()
    }

    private fun showRemoveFriendDialog(friend: TrustedPeer) {
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(getString(R.string.friends_remove_title, friend.name))
            .setMessage(R.string.friends_remove_body)
            .setNegativeButton(R.string.dialog_cancel, null)
            .setPositiveButton(R.string.friends_action_remove) { _, _ ->
                Haptics.confirm(binding.root)
                lifecycleScope.launch { app.prefs.removeTrustedPeer(friend.peerId) }
                (activity as? MainActivity)?.showToast(getString(R.string.friends_removed_toast, friend.name))
            }
            .show()
    }

    override fun onDestroyView() {
        _binding = null
        super.onDestroyView()
    }
}
