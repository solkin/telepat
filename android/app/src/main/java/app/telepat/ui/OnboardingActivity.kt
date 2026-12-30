package app.telepat.ui

import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.text.SpannableString
import android.text.Spanned
import android.text.TextPaint
import android.text.method.LinkMovementMethod
import android.text.style.ClickableSpan
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.updatePadding
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.RecyclerView
import androidx.viewpager2.widget.ViewPager2
import app.telepat.R
import app.telepat.TelepatApplication
import app.telepat.databinding.ActivityOnboardingBinding
import app.telepat.databinding.ItemOnboardingPageBinding
import app.telepat.ui.view.OnboardingIllustrationView
import com.google.android.material.color.MaterialColors
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class OnboardingActivity : AppCompatActivity() {

    companion object {
        private const val URL_TERMS = "https://telepat.app/terms"
        private const val URL_PRIVACY = "https://telepat.app/privacy"
    }

    private lateinit var binding: ActivityOnboardingBinding
    private val app by lazy { application as TelepatApplication }

    private var deviceNameInput: String = ""
    private var legalAccepted: Boolean = false
    private var shareWithEveryone: Boolean = true
    private var adapter: OnboardingAdapter? = null

    private data class PageSpec(
        val illustrationMode: OnboardingIllustrationView.Mode,
        val titleRes: Int,
        val bodyRes: Int,
        val isShareChoicePage: Boolean = false,
    )

    private val pages = listOf(
        PageSpec(
            illustrationMode = OnboardingIllustrationView.Mode.P2P_ROUTE,
            titleRes = R.string.onb_p1_title,
            bodyRes = R.string.onb_p1_body,
            isShareChoicePage = false,
        ),
        PageSpec(
            illustrationMode = OnboardingIllustrationView.Mode.DUAL_SEED,
            titleRes = R.string.onb_p2_title,
            bodyRes = R.string.onb_p2_body,
            isShareChoicePage = true,
        ),
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        binding = ActivityOnboardingBinding.inflate(layoutInflater)
        setContentView(binding.root)

        ViewCompat.setOnApplyWindowInsetsListener(binding.onboardingRoot) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime())
            v.updatePadding(top = bars.top, bottom = bars.bottom)
            insets
        }

        renderDots(0)
        setupLegalConsent()
        lifecycleScope.launch {
            val snap = app.prefs.settings.first()
            deviceNameInput = snap.deviceName
            legalAccepted = snap.legalAcceptedAtMs > 0L
            binding.checkLegalConsent.isChecked = legalAccepted
            setupPager()
        }
    }

    private fun setupLegalConsent() {
        val termsLabel = getString(R.string.onb_legal_terms)
        val privacyLabel = getString(R.string.onb_legal_privacy)
        val fullText = getString(R.string.onb_legal_consent_fmt, termsLabel, privacyLabel)
        val linkColor = MaterialColors.getColor(
            binding.root,
            androidx.appcompat.R.attr.colorPrimary,
            0xFF0061A4.toInt(),
        )

        val spannable = SpannableString(fullText)
        applyLinkSpan(spannable, fullText, termsLabel, URL_TERMS, linkColor)
        applyLinkSpan(spannable, fullText, privacyLabel, URL_PRIVACY, linkColor)

        binding.txtLegalConsent.text = spannable
        binding.txtLegalConsent.movementMethod = LinkMovementMethod.getInstance()
        binding.txtLegalConsent.highlightColor = Color.TRANSPARENT

        binding.checkLegalConsent.setOnCheckedChangeListener { btn, isChecked ->
            if (legalAccepted != isChecked) {
                Haptics.toggle(btn, isChecked)
            }
            legalAccepted = isChecked
            binding.onboardingPager.isUserInputEnabled = legalAccepted
            syncBottomControls(binding.onboardingPager.currentItem)
        }
    }

    private fun applyLinkSpan(
        spannable: SpannableString,
        fullText: String,
        target: String,
        url: String,
        linkColor: Int,
    ) {
        val start = fullText.indexOf(target)
        if (start < 0) return
        spannable.setSpan(
            object : ClickableSpan() {
                override fun onClick(widget: View) {
                    Haptics.select(widget)
                    runCatching {
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                    }
                }

                override fun updateDrawState(ds: TextPaint) {
                    super.updateDrawState(ds)
                    ds.color = linkColor
                    ds.isUnderlineText = true
                }
            },
            start,
            start + target.length,
            Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
        )
    }

    private fun syncBottomControls(position: Int) {
        val isLast = position == pages.lastIndex
        binding.legalConsentContainer.visibility = if (isLast) View.GONE else View.VISIBLE
        binding.btnNext.setText(if (isLast) R.string.onb_cta_enable_share else R.string.onb_next)
        binding.btnNext.isEnabled = legalAccepted
        binding.btnSecondary.visibility = if (isLast) View.VISIBLE else View.GONE
    }

    private fun setupPager() {
        val pagerAdapter = OnboardingAdapter()
        adapter = pagerAdapter
        binding.onboardingPager.adapter = pagerAdapter
        binding.onboardingPager.isUserInputEnabled = legalAccepted
        renderDots(0)
        syncBottomControls(0)

        binding.onboardingPager.registerOnPageChangeCallback(object : ViewPager2.OnPageChangeCallback() {
            override fun onPageSelected(position: Int) {
                Haptics.tick(binding.onboardingPager)
                renderDots(position)
                syncBottomControls(position)
            }
        })

        binding.btnNext.setOnClickListener {
            val cur = binding.onboardingPager.currentItem
            if (!legalAccepted) {
                Haptics.reject(it)
                return@setOnClickListener
            }
            if (cur < pages.lastIndex) {
                Haptics.select(it)
                binding.onboardingPager.setCurrentItem(cur + 1, true)
            } else {
                Haptics.confirm(it)
                finishOnboarding(enableSharing = true)
            }
        }

        binding.btnSecondary.setOnClickListener {
            Haptics.select(it)
            finishOnboarding(enableSharing = false)
        }
    }

    private fun finishOnboarding(enableSharing: Boolean) {
        lifecycleScope.launch {
            app.prefs.completeOnboarding(
                deviceName = deviceNameInput,
                publicExit = if (enableSharing) shareWithEveryone else null,
            )
            startActivity(
                Intent(this@OnboardingActivity, MainActivity::class.java)
                    .putExtra(MainActivity.EXTRA_AUTOSTART_SEED, enableSharing)
                    .putExtra(MainActivity.EXTRA_FIRST_RUN_HINT, true)
                    .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_NEW_TASK)
            )
            finish()
        }
    }

    private fun renderDots(activeIndex: Int) {
        val density = resources.displayMetrics.density
        val activeColor = MaterialColors.getColor(binding.root, androidx.appcompat.R.attr.colorPrimary, 0xFF0061A4.toInt())
        val inactiveColor = MaterialColors.getColor(binding.root, com.google.android.material.R.attr.colorOutlineVariant, 0xFF8892A0.toInt())

        if (binding.dotsContainer.childCount != pages.size) {
            binding.dotsContainer.removeAllViews()
            for (i in pages.indices) {
                val dot = View(this)
                dot.layoutParams = LinearLayout.LayoutParams((8 * density).toInt(), (8 * density).toInt()).apply {
                    marginEnd = (6 * density).toInt()
                }
                dot.background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 4f * density
                }
                binding.dotsContainer.addView(dot)
            }
        }

        val applyState = {
            for (i in 0 until binding.dotsContainer.childCount) {
                val dot = binding.dotsContainer.getChildAt(i)
                val isActive = i == activeIndex
                val targetW = ((if (isActive) 28 else 8) * density).toInt()
                val lp = dot.layoutParams as LinearLayout.LayoutParams
                if (lp.width != targetW) {
                    lp.width = targetW
                    dot.layoutParams = lp
                }
                (dot.background as? GradientDrawable)?.setColor(if (isActive) activeColor else inactiveColor)
            }
        }
        if (binding.dotsContainer.isInLayout) {
            binding.dotsContainer.post(applyState)
        } else {
            applyState()
        }
    }

    private inner class OnboardingAdapter : RecyclerView.Adapter<OnboardingAdapter.PageHolder>() {
        inner class PageHolder(val itemBinding: ItemOnboardingPageBinding) :
            RecyclerView.ViewHolder(itemBinding.root)

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): PageHolder {
            val b = ItemOnboardingPageBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return PageHolder(b)
        }

        override fun getItemCount(): Int = pages.size

        override fun onBindViewHolder(holder: PageHolder, position: Int) {
            val page = pages[position]
            val b = holder.itemBinding
            val density = resources.displayMetrics.density
            val targetH = ((if (page.isShareChoicePage) 144 else 196) * density).toInt()
            if (b.onboardingIllustration.layoutParams.height != targetH) {
                b.onboardingIllustration.layoutParams = b.onboardingIllustration.layoutParams.apply {
                    height = targetH
                }
            }
            b.onboardingIllustration.setMode(page.illustrationMode)
            b.txtTitle.setText(page.titleRes)
            b.txtBody.setText(page.bodyRes)

            if (!page.isShareChoicePage) {
                b.layoutDeviceName.visibility = View.VISIBLE
                b.shareChoiceContainer.visibility = View.GONE
                if (b.inputDeviceName.text?.toString() != deviceNameInput) {
                    b.inputDeviceName.setText(deviceNameInput)
                }
                b.inputDeviceName.addTextChangedListener(SimpleAfterTextWatcher { deviceNameInput = it })
            } else {
                b.layoutDeviceName.visibility = View.GONE
                b.shareChoiceContainer.visibility = View.VISIBLE
                bindShareCards(b)
                b.cardChoicePublic.setOnClickListener {
                    if (!shareWithEveryone) {
                        Haptics.select(it)
                        shareWithEveryone = true
                        bindShareCards(b)
                    }
                }
                b.cardChoiceFriends.setOnClickListener {
                    if (shareWithEveryone) {
                        Haptics.select(it)
                        shareWithEveryone = false
                        bindShareCards(b)
                    }
                }
            }
        }

        private fun bindShareCards(b: ItemOnboardingPageBinding) {
            val density = resources.displayMetrics.density
            val selectedBg = MaterialColors.getColor(b.root, com.google.android.material.R.attr.colorSecondaryContainer, 0xFFD3E5F5.toInt())
            val normalBg = MaterialColors.getColor(b.root, com.google.android.material.R.attr.colorSurfaceContainer, 0xFFECEEF3.toInt())
            val strokeSelected = MaterialColors.getColor(b.root, androidx.appcompat.R.attr.colorPrimary, 0xFF0061A4.toInt())
            val strokeWidthPx = (2f * density).toInt().coerceAtLeast(2)

            b.cardChoicePublic.setCardBackgroundColor(if (shareWithEveryone) selectedBg else normalBg)
            b.cardChoicePublic.strokeWidth = if (shareWithEveryone) strokeWidthPx else 0
            b.cardChoicePublic.strokeColor = strokeSelected

            b.cardChoiceFriends.setCardBackgroundColor(if (!shareWithEveryone) selectedBg else normalBg)
            b.cardChoiceFriends.strokeWidth = if (!shareWithEveryone) strokeWidthPx else 0
            b.cardChoiceFriends.strokeColor = strokeSelected
        }
    }
}

internal class SimpleAfterTextWatcher(
    private val onChanged: (String) -> Unit,
) : android.text.TextWatcher {
    override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
    override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
    override fun afterTextChanged(s: android.text.Editable?) {
        onChanged(s?.toString().orEmpty())
    }
}
