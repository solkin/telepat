package app.telepat.ui.view

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.util.AttributeSet
import android.view.MotionEvent
import android.view.View
import androidx.core.content.ContextCompat
import androidx.interpolator.view.animation.FastOutSlowInInterpolator
import app.telepat.R
import app.telepat.data.StatsBar
import app.telepat.ui.Haptics
import com.google.android.material.color.MaterialColors
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

/**
 * Material 3 Expressive 12-bar rounded vertical histogram.
 * Smoothly interpolates individual bar heights ONLY when visual qualityPct values change
 * (preventing repeated bottom-up re-animations on per-second byte/sample ticks).
 */
class QualityBarChartView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : View(context, attrs) {

    var onBarFocused: ((StatsBar?) -> Unit)? = null

    private var bars: List<StatsBar> = List(BAR_COUNT) { StatsBar(0L, 0, 0L, 0L, 0, 0, 0) }
    private val displayedPcts = FloatArray(BAR_COUNT)
    private val startPcts = FloatArray(BAR_COUNT)
    private val targetPcts = FloatArray(BAR_COUNT)
    private var animator: ValueAnimator? = null
    private var focusedIndex: Int = -1

    private val density = resources.displayMetrics.density
    private val trackPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val barPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val rect = RectF()

    private val colorTrack = MaterialColors.getColor(
        this,
        com.google.android.material.R.attr.colorSurfaceContainerHighest,
        0xFF2B2F36.toInt(),
    )
    private val colorHigh = ContextCompat.getColor(context, R.color.quality_high)
    private val colorMed = ContextCompat.getColor(context, R.color.quality_medium)
    private val colorLow = ContextCompat.getColor(context, R.color.quality_low)
    private val colorPrimary = MaterialColors.getColor(
        this,
        androidx.appcompat.R.attr.colorPrimary,
        0xFF0061A4.toInt(),
    )

    init {
        trackPaint.color = colorTrack
        isClickable = true
    }

    fun setBars(newBars: List<StatsBar>, animate: Boolean = true) {
        val normalized = if (newBars.size >= BAR_COUNT) {
            newBars.takeLast(BAR_COUNT)
        } else {
            List(BAR_COUNT - newBars.size) { StatsBar(0L, 0, 0L, 0L, 0, 0, 0) } + newBars
        }
        // Always keep latest StatsBar metadata (bytes/speed/samples) for scrub tooltips.
        bars = normalized

        var heightsChanged = false
        for (i in 0 until BAR_COUNT) {
            val nextPct = normalized[i].qualityPct.coerceIn(0, 100).toFloat()
            if (abs(nextPct - targetPcts[i]) > 0.01f) {
                heightsChanged = true
            }
            targetPcts[i] = nextPct
        }
        if (!heightsChanged) return

        animator?.cancel()
        if (animate && isAttachedToWindow) {
            for (i in 0 until BAR_COUNT) startPcts[i] = displayedPcts[i]
            animator = ValueAnimator.ofFloat(0f, 1f).apply {
                duration = 320L
                interpolator = FastOutSlowInInterpolator()
                addUpdateListener { anim ->
                    val t = anim.animatedValue as Float
                    for (i in 0 until BAR_COUNT) {
                        displayedPcts[i] = startPcts[i] + (targetPcts[i] - startPcts[i]) * t
                    }
                    invalidate()
                }
                start()
            }
        } else {
            for (i in 0 until BAR_COUNT) displayedPcts[i] = targetPcts[i]
            invalidate()
        }
    }

    override fun onDetachedFromWindow() {
        animator?.cancel()
        animator = null
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val availW = (width - paddingLeft - paddingRight).toFloat()
        val availH = (height - paddingTop - paddingBottom).toFloat()
        if (availW <= 0f || availH <= 0f) return

        val minGap = 6f * density
        val maxBarW = 16f * density
        val rawBarW = ((availW - minGap * (BAR_COUNT - 1)) / BAR_COUNT).coerceAtLeast(4f * density)
        val barW = min(rawBarW, maxBarW)
        val slotW = availW / BAR_COUNT
        val corner = min(barW / 2f, 8f * density)
        val minBarH = min(barW, 10f * density)

        for (i in 0 until BAR_COUNT) {
            val left = paddingLeft + i * slotW + (slotW - barW) / 2f
            val right = left + barW

            // Tonal pill track
            rect.set(left, paddingTop.toFloat(), right, paddingTop + availH)
            canvas.drawRoundRect(rect, corner, corner, trackPaint)

            val pct = displayedPcts[i]
            if (pct <= 0.5f) continue

            val targetH = max(minBarH, availH * (pct / 100f))
            val top = paddingTop + availH - targetH

            val barPct = if (bars[i].qualityPct > 0) bars[i].qualityPct.coerceIn(0, 100) else pct.toInt().coerceIn(0, 100)
            barPaint.color = when {
                barPct >= 80 -> colorHigh
                barPct >= 50 -> colorMed
                barPct > 0 -> colorLow
                else -> colorPrimary
            }
            barPaint.alpha = if (focusedIndex == -1 || focusedIndex == i) 255 else 115

            rect.set(left, top, right, paddingTop + availH)
            canvas.drawRoundRect(rect, corner, corner, barPaint)
        }
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (bars.isEmpty()) return super.onTouchEvent(event)
        when (event.action) {
            MotionEvent.ACTION_DOWN, MotionEvent.ACTION_MOVE -> {
                val availW = (width - paddingLeft - paddingRight).toFloat().coerceAtLeast(1f)
                val relX = (event.x - paddingLeft).coerceIn(0f, availW - 1f)
                val idx = ((relX / availW) * BAR_COUNT).toInt().coerceIn(0, BAR_COUNT - 1)
                if (idx != focusedIndex) {
                    focusedIndex = idx
                    Haptics.tick(this)
                    onBarFocused?.invoke(bars[idx])
                    invalidate()
                }
                return true
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                if (focusedIndex != -1) {
                    focusedIndex = -1
                    onBarFocused?.invoke(null)
                    invalidate()
                }
                if (event.action == MotionEvent.ACTION_UP) performClick()
                return true
            }
        }
        return super.onTouchEvent(event)
    }

    override fun performClick(): Boolean = super.performClick()

    companion object {
        private const val BAR_COUNT = 12
    }
}
