package app.telepat.ui

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.updatePadding
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import app.telepat.BuildConfig
import app.telepat.R
import app.telepat.TelepatApplication
import app.telepat.data.AppSettingsSnapshot
import app.telepat.data.SeederLimits
import app.telepat.data.SharingPreset
import app.telepat.data.detectPreset
import app.telepat.databinding.ActivitySettingsBinding
import app.telepat.databinding.DialogCoordinatorBinding
import app.telepat.net.CoordinatorUrlValidator
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.slider.Slider
import com.google.android.material.snackbar.Snackbar
import kotlinx.coroutines.launch

class SettingsActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySettingsBinding
    private val app by lazy { application as TelepatApplication }

    private var suppressListeners = false
    private var settingsLoaded = false
    private var latestSettings = AppSettingsSnapshot()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        binding = ActivitySettingsBinding.inflate(layoutInflater)
        setContentView(binding.root)

        ViewCompat.setOnApplyWindowInsetsListener(binding.settingsRoot) { v, insets ->
            val sys = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.updatePadding(top = sys.top, bottom = sys.bottom)
            insets
        }

        binding.toolbarSettings.setNavigationOnClickListener {
            Haptics.select(it)
            finish()
        }

        setupPresets()
        setupLimitsControls()
        setupAdvancedControls()

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    app.prefs.settings.collect { snap ->
                        latestSettings = snap
                        renderSettings(snap)
                    }
                }
                launch {
                    app.engine.identity.collect { id ->
                        binding.txtOwnPeerId.text = id?.peerId?.chunked(16)?.joinToString(" ") ?: "—"
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshBatteryOptStatus()
    }

    private fun setupPresets() {
        binding.togglePresets.addOnButtonCheckedListener { group, checkedId, isChecked ->
            if (suppressListeners || !settingsLoaded || !isChecked) return@addOnButtonCheckedListener
            Haptics.select(group)
            lifecycleScope.launch {
                when (checkedId) {
                    R.id.btnPresetGentle -> app.prefs.updateLimits {
                        it.copy(
                            dailyVolumeLimitMb = 2_048L,
                            speedLimitMbps = 5,
                            wifiOnly = true,
                            chargingOnly = false,
                            minBatteryPct = 35,
                        )
                    }
                    R.id.btnPresetBalanced -> app.prefs.updateLimits {
                        it.copy(
                            dailyVolumeLimitMb = 0L,
                            speedLimitMbps = SeederLimits.DEFAULT_OPTIMAL_SPEED_MBPS,
                            wifiOnly = false,
                            chargingOnly = false,
                            minBatteryPct = 25,
                        )
                    }
                    R.id.btnPresetMax -> app.prefs.updateLimits {
                        it.copy(
                            dailyVolumeLimitMb = 0L,
                            speedLimitMbps = 0,
                            wifiOnly = false,
                            chargingOnly = false,
                            minBatteryPct = 15,
                        )
                    }
                }
            }
        }
    }

    private fun setupLimitsControls() {
        binding.chipVol500Mb.text = getString(R.string.settings_volume_mb, 500)
        binding.chipVol2Gb.text = getString(R.string.settings_volume_gb, 2)
        binding.chipVol5Gb.text = getString(R.string.settings_volume_gb, 5)
        binding.chipVol10Gb.text = getString(R.string.settings_volume_gb, 10)

        binding.chipGroupVolume.setOnCheckedStateChangeListener { group, checkedIds ->
            if (suppressListeners || !settingsLoaded || checkedIds.isEmpty()) return@setOnCheckedStateChangeListener
            Haptics.select(group)
            val mb = when (checkedIds.first()) {
                R.id.chipVol500Mb -> 500L
                R.id.chipVol2Gb -> 2_048L
                R.id.chipVol5Gb -> 5_120L
                R.id.chipVol10Gb -> 10_240L
                else -> 0L
            }
            lifecycleScope.launch { app.prefs.updateLimits { it.copy(dailyVolumeLimitMb = mb) } }
        }

        binding.sliderSpeed.setLabelFormatter { v ->
            val intV = v.toInt()
            if (intV >= 55) getString(R.string.settings_speed_unlimited)
            else getString(R.string.settings_speed_value_mbps, intV)
        }
        binding.sliderSpeed.addOnChangeListener { slider, value, fromUser ->
            if (!fromUser) return@addOnChangeListener
            Haptics.tick(slider)
            updateSpeedLabel(value.toInt())
        }
        binding.sliderSpeed.addOnSliderTouchListener(object : Slider.OnSliderTouchListener {
            override fun onStartTrackingTouch(slider: Slider) = Unit
            override fun onStopTrackingTouch(slider: Slider) {
                val intV = slider.value.toInt()
                val mbps = if (intV >= 55) 0 else intV
                lifecycleScope.launch { app.prefs.updateLimits { it.copy(speedLimitMbps = mbps) } }
            }
        })

        binding.switchWifiOnly.setOnCheckedChangeListener { btn, checked ->
            if (suppressListeners || !settingsLoaded) return@setOnCheckedChangeListener
            Haptics.toggle(btn, checked)
            lifecycleScope.launch { app.prefs.updateLimits { it.copy(wifiOnly = checked) } }
        }

        binding.switchChargingOnly.setOnCheckedChangeListener { btn, checked ->
            if (suppressListeners || !settingsLoaded) return@setOnCheckedChangeListener
            Haptics.toggle(btn, checked)
            lifecycleScope.launch { app.prefs.updateLimits { it.copy(chargingOnly = checked) } }
        }

        binding.switchPauseForeignVpn.setOnCheckedChangeListener { btn, checked ->
            if (suppressListeners || !settingsLoaded) return@setOnCheckedChangeListener
            Haptics.toggle(btn, checked)
            lifecycleScope.launch { app.prefs.updateLimits { it.copy(pauseOnForeignVpn = checked) } }
        }

        binding.sliderMinBattery.addOnChangeListener { slider, value, fromUser ->
            if (!fromUser) return@addOnChangeListener
            Haptics.tick(slider)
            binding.txtMinBattery.text = getString(R.string.settings_min_battery, value.toInt())
        }
        binding.sliderMinBattery.addOnSliderTouchListener(object : Slider.OnSliderTouchListener {
            override fun onStartTrackingTouch(slider: Slider) = Unit
            override fun onStopTrackingTouch(slider: Slider) {
                val pct = slider.value.toInt()
                lifecycleScope.launch { app.prefs.updateLimits { it.copy(minBatteryPct = pct) } }
            }
        })

        binding.cardBatteryOpt.setOnClickListener {
            Haptics.select(it)
            requestIgnoreBatteryOptimizations()
        }
    }

    private fun setupAdvancedControls() {
        binding.rowOwnPeerId.setOnClickListener { v ->
            val peerId = app.engine.identity.value?.peerId ?: return@setOnClickListener
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("Telepat ID", peerId))
            Haptics.confirm(v)
            Snackbar.make(binding.root, R.string.copied_to_clipboard, Snackbar.LENGTH_SHORT).show()
        }

        binding.btnCoordinator.setOnClickListener {
            Haptics.select(it)
            showCoordinatorDialog()
        }

        binding.btnReplayOnboarding.setOnClickListener {
            Haptics.select(it)
            lifecycleScope.launch {
                app.prefs.resetOnboarding()
                startActivity(
                    Intent(this@SettingsActivity, OnboardingActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_NEW_TASK)
                )
                finish()
            }
        }
    }

    private fun renderSettings(snap: AppSettingsSnapshot) {
        suppressListeners = true
        val lim = snap.limits

        when (lim.detectPreset()) {
            SharingPreset.GENTLE -> {
                binding.togglePresets.check(R.id.btnPresetGentle)
                binding.txtPresetDesc.setText(R.string.settings_preset_desc_gentle)
            }
            SharingPreset.BALANCED -> {
                binding.togglePresets.check(R.id.btnPresetBalanced)
                binding.txtPresetDesc.setText(R.string.settings_preset_desc_balanced)
            }
            SharingPreset.MAX -> {
                binding.togglePresets.check(R.id.btnPresetMax)
                binding.txtPresetDesc.setText(R.string.settings_preset_desc_max)
            }
            SharingPreset.CUSTOM -> {
                binding.togglePresets.clearChecked()
                binding.txtPresetDesc.setText(R.string.settings_preset_desc_custom)
            }
        }

        val chipId = when (lim.dailyVolumeLimitMb) {
            500L -> R.id.chipVol500Mb
            2_048L -> R.id.chipVol2Gb
            5_120L -> R.id.chipVol5Gb
            10_240L -> R.id.chipVol10Gb
            else -> R.id.chipVolUnlimited
        }
        binding.chipGroupVolume.check(chipId)

        val sliderVal = if (lim.isSpeedUnlimited) 55f else lim.speedLimitMbps.coerceIn(5, 50).toFloat()
        binding.sliderSpeed.value = sliderVal
        updateSpeedLabel(sliderVal.toInt())

        binding.switchWifiOnly.isChecked = lim.wifiOnly
        binding.switchChargingOnly.isChecked = lim.chargingOnly
        binding.switchPauseForeignVpn.isChecked = lim.pauseOnForeignVpn
        binding.sliderMinBattery.value = lim.minBatteryPct.coerceIn(15, 60).toFloat()
        binding.txtMinBattery.text = getString(R.string.settings_min_battery, lim.minBatteryPct)
        suppressListeners = false
        settingsLoaded = true
        refreshBatteryOptStatus()
    }

    private fun updateSpeedLabel(sliderValue: Int) {
        binding.txtSpeedValue.text = if (sliderValue >= 55) {
            getString(R.string.settings_speed_unlimited)
        } else {
            getString(R.string.settings_speed_value_mbps, sliderValue)
        }
    }

    private fun refreshBatteryOptStatus() {
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        val ignoring = pm.isIgnoringBatteryOptimizations(packageName)
        binding.txtBatteryOptStatus.setText(
            if (ignoring) R.string.settings_battery_opt_granted else R.string.settings_battery_opt_needed
        )
    }

    @SuppressLint("BatteryLife")
    private fun requestIgnoreBatteryOptimizations() {
        val directIntent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
            .setData(Uri.parse("package:$packageName"))
        runCatching {
            startActivity(directIntent)
        }.onFailure {
            runCatching { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
        }
    }

    private fun showCoordinatorDialog() {
        val dlgBinding = DialogCoordinatorBinding.inflate(layoutInflater)
        dlgBinding.inputDialogCoordUrl.setText(latestSettings.coordinatorUrl)
        dlgBinding.inputDialogInvite.setText(latestSettings.coordinatorInvite)
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.dialog_coord_title)
            .setView(dlgBinding.root)
            .setNegativeButton(R.string.dialog_cancel, null)
            .setPositiveButton(R.string.dialog_save) { _, _ ->
                val url = dlgBinding.inputDialogCoordUrl.text?.toString().orEmpty().trim()
                val invite = dlgBinding.inputDialogInvite.text?.toString().orEmpty().trim()
                if (!CoordinatorUrlValidator.isAllowed(url, allowCleartext = BuildConfig.DEBUG)) {
                    Haptics.reject(binding.root)
                    Snackbar.make(binding.root, R.string.dialog_coord_invalid_url, Snackbar.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                Haptics.confirm(binding.root)
                lifecycleScope.launch {
                    app.prefs.setCoordinator(url, invite)
                    app.engine.forceReconnectCoordinator()
                }
            }
            .show()
    }
}
