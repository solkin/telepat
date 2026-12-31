package app.telepat.ui

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.updateLayoutParams
import androidx.core.view.updatePadding
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import app.telepat.BuildConfig
import app.telepat.R
import app.telepat.TelepatApplication
import app.telepat.crypto.TelepatCrypto
import app.telepat.databinding.ActivityMainBinding
import app.telepat.net.CoordinatorUrlValidator
import app.telepat.service.EngineFeedback
import app.telepat.service.ImportFriendResult
import app.telepat.service.TelepatSeedService
import app.telepat.service.TelepatVpnService
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.snackbar.Snackbar
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_AUTOSTART_VPN = "autostart_vpn"
        const val EXTRA_AUTOSTART_SEED = "autostart_seed"
        const val EXTRA_FIRST_RUN_HINT = "first_run_hint"
    }

    private lateinit var binding: ActivityMainBinding
    private val app by lazy { application as TelepatApplication }

    private var pendingVpnPeerId: String? = null
    private var batteryOptPromptedThisSession = false
    var showFirstRunConnectHint: Boolean = false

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

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional notification permission on API 33+ */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        showFirstRunConnectHint = intent?.getBooleanExtra(EXTRA_FIRST_RUN_HINT, false) == true

        ViewCompat.setOnApplyWindowInsetsListener(binding.mainRoot) { _, insets ->
            val sys = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            binding.fragmentContainer.updatePadding(top = sys.top)
            binding.bottomNav.updatePadding(bottom = sys.bottom)
            binding.fragmentContainer.updateLayoutParams<androidx.coordinatorlayout.widget.CoordinatorLayout.LayoutParams> {
                bottomMargin = (80 * resources.displayMetrics.density).toInt() + sys.bottom
            }
            insets
        }

        setupBottomNav(savedInstanceState)
        observeFeedback()
        handleDeepLink(intent)

        lifecycleScope.launch {
            val snap = app.prefs.settings.first()
            if (!snap.onboardingDone) {
                startActivity(Intent(this@MainActivity, OnboardingActivity::class.java))
                finish()
                return@launch
            }
            requestNotificationPermissionIfNeeded()
            if (intent?.getBooleanExtra(EXTRA_AUTOSTART_SEED, false) == true) {
                requestSetSeeding(true)
            }
            if (intent?.getBooleanExtra(EXTRA_AUTOSTART_VPN, false) == true) {
                app.engine.resolveConnectablePeer()?.let { target ->
                    requestConnectVpn(target.peerId)
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleDeepLink(intent)
    }

    private fun setupBottomNav(savedInstanceState: Bundle?) {
        binding.bottomNav.setOnItemSelectedListener { item ->
            Haptics.select(binding.bottomNav)
            val fragment: Fragment = when (item.itemId) {
                R.id.nav_seed -> SeedFragment()
                R.id.nav_friends -> FriendsFragment()
                else -> ConnectFragment()
            }
            supportFragmentManager.beginTransaction()
                .replace(R.id.fragmentContainer, fragment)
                .commit()
            true
        }
        if (savedInstanceState == null) {
            binding.bottomNav.selectedItemId = R.id.nav_connect
        }
    }

    fun navigateToTab(menuItemId: Int) {
        binding.bottomNav.selectedItemId = menuItemId
    }

    fun openSettings() {
        startActivity(Intent(this, SettingsActivity::class.java))
    }

    fun requestConnectVpn(peerId: String?) {
        val target = app.engine.resolveConnectablePeer(peerId)
        if (target == null) {
            Haptics.reject(binding.root)
            showToast(getString(R.string.peer_offline_cannot_connect))
            return
        }
        showFirstRunConnectHint = false
        requestNotificationPermissionIfNeeded()
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            pendingVpnPeerId = target.peerId
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            launchVpnService(target.peerId)
        }
    }

    fun requestDisconnectVpn() {
        startService(Intent(this, TelepatVpnService::class.java).setAction(TelepatVpnService.ACTION_STOP))
    }

    fun requestSwitchPeer(peerId: String) {
        if (!app.engine.canConnectPeer(peerId)) {
            Haptics.reject(binding.root)
            showToast(getString(R.string.peer_offline_cannot_connect))
            return
        }
        startService(
            Intent(this, TelepatVpnService::class.java)
                .setAction(TelepatVpnService.ACTION_SWITCH_PEER)
                .putExtra(TelepatVpnService.EXTRA_PEER_ID, peerId)
        )
    }

    fun requestSetSeeding(enabled: Boolean) {
        val notifGranted = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        requestNotificationPermissionIfNeeded()
        if (enabled) {
            startForegroundService(Intent(this, TelepatSeedService::class.java).setAction(TelepatSeedService.ACTION_START))
            if (notifGranted && !batteryOptPromptedThisSession && !isIgnoringBatteryOptimizations()) {
                batteryOptPromptedThisSession = true
                requestIgnoreBatteryOptimizations()
            }
        } else {
            startService(Intent(this, TelepatSeedService::class.java).setAction(TelepatSeedService.ACTION_STOP))
        }
    }

    fun isIgnoringBatteryOptimizations(): Boolean {
        val pm = getSystemService(POWER_SERVICE) as PowerManager
        return pm.isIgnoringBatteryOptimizations(packageName)
    }

    @SuppressLint("BatteryLife")
    fun requestIgnoreBatteryOptimizations() {
        val directIntent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
            .setData(Uri.parse("package:$packageName"))
        runCatching {
            startActivity(directIntent)
        }.onFailure {
            runCatching { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
        }
    }

    fun showToast(message: String) {
        Snackbar.make(binding.mainRoot, message, Snackbar.LENGTH_SHORT)
            .setAnchorView(binding.bottomNav)
            .show()
    }

    private fun launchVpnService(peerId: String?) {
        val target = app.engine.resolveConnectablePeer(peerId)
        if (target == null) {
            Haptics.reject(binding.root)
            showToast(getString(R.string.peer_offline_cannot_connect))
            return
        }
        val intent = Intent(this, TelepatVpnService::class.java)
            .setAction(TelepatVpnService.ACTION_START)
            .putExtra(TelepatVpnService.EXTRA_PEER_ID, target.peerId)
        startForegroundService(intent)
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun handleDeepLink(intent: Intent?) {
        val uri = intent?.dataString ?: return
        intent.data = null
        if (isFinishing || isDestroyed) return
        if (uri.startsWith("telepat://coord/v1")) {
            val parsedUri = Uri.parse(uri)
            val url = parsedUri.getQueryParameter("url").orEmpty().trim()
            val invite = parsedUri.getQueryParameter("invite").orEmpty().trim()
            if (!CoordinatorUrlValidator.isAllowed(url, allowCleartext = BuildConfig.DEBUG)) {
                Haptics.reject(binding.root)
                showToast(getString(R.string.dialog_coord_invalid_url))
                return
            }
            MaterialAlertDialogBuilder(this)
                .setTitle(R.string.dialog_deeplink_coord_title)
                .setMessage(getString(R.string.dialog_deeplink_coord_body, url))
                .setNegativeButton(R.string.dialog_cancel, null)
                .setPositiveButton(R.string.dialog_deeplink_coord_confirm) { _, _ ->
                    Haptics.confirm(binding.root)
                    lifecycleScope.launch {
                        app.prefs.setCoordinator(url, invite)
                        app.engine.forceReconnectCoordinator()
                    }
                }
                .show()
            return
        }
        if (!uri.contains("telepat://peer/v1")) return
        val parsed = TelepatCrypto.parsePeerInviteUri(uri)
        if (parsed == null) {
            Haptics.reject(binding.root)
            showToast(getString(R.string.dialog_add_peer_invalid))
            return
        }
        if (parsed.peerId == app.engine.identity.value?.peerId) {
            Haptics.reject(binding.root)
            showToast(getString(R.string.friends_self_invite_error))
            return
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(getString(R.string.dialog_deeplink_peer_title, parsed.name))
            .setMessage(R.string.dialog_deeplink_peer_body)
            .setNegativeButton(R.string.dialog_cancel, null)
            .setPositiveButton(R.string.dialog_deeplink_peer_confirm) { _, _ ->
                lifecycleScope.launch {
                    when (val res = app.engine.importFriendInviteUri(uri)) {
                        is ImportFriendResult.Added -> {
                            Haptics.confirm(binding.root)
                            val msg = if (res.isMutual) {
                                getString(R.string.friends_added_mutual_toast, res.name)
                            } else {
                                getString(R.string.dialog_add_peer_added, res.name)
                            }
                            showToast(msg)
                        }
                        ImportFriendResult.SelfInvite -> {
                            Haptics.reject(binding.root)
                            showToast(getString(R.string.friends_self_invite_error))
                        }
                        ImportFriendResult.InvalidUri -> {
                            Haptics.reject(binding.root)
                            showToast(getString(R.string.dialog_add_peer_invalid))
                        }
                    }
                }
            }
            .show()
    }

    private fun observeFeedback() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                app.engine.feedback.collect { ev ->
                    val text = when (ev) {
                        is EngineFeedback.ThanksSent -> {
                            Haptics.confirm(binding.root)
                            getString(R.string.say_thanks_sent, ev.peerName)
                        }
                        is EngineFeedback.ThanksCooldown -> {
                            Haptics.reject(binding.root)
                            getString(R.string.say_thanks_cooldown)
                        }
                        is EngineFeedback.ThanksReceived -> {
                            Haptics.confirm(binding.root)
                            getString(R.string.seed_thanks_toast, ev.totalThanks)
                        }
                        is EngineFeedback.PeerFailover -> {
                            Haptics.tick(binding.root)
                            getString(R.string.peer_failover_toast, ev.flagEmoji, ev.peerName)
                        }
                        is EngineFeedback.FriendMutualAdded -> {
                            Haptics.confirm(binding.root)
                            getString(R.string.friends_mutual_added_toast, ev.peerName)
                        }
                        is EngineFeedback.FriendPaired -> {
                            Haptics.confirm(binding.root)
                            getString(R.string.friends_paired_toast, ev.peerName)
                        }
                        is EngineFeedback.CoordinatorError -> "${ev.code}: ${ev.message}"
                    }
                    showToast(text)
                }
            }
        }
    }
}
