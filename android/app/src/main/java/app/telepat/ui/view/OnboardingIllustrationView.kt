package app.telepat.ui.view

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.DashPathEffect
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PointF
import android.graphics.RectF
import android.util.AttributeSet
import android.util.TypedValue
import android.view.View
import android.view.animation.LinearInterpolator
import app.telepat.R
import com.google.android.material.color.MaterialColors
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

/**
 * Animated Material 3 Expressive onboarding infographic explaining Telepat at a glance:
 *  - MODE_P2P_ROUTE: Your phone routes directly through friends' phones in different regions (DE / NL / JP) to the open web.
 *  - MODE_DUAL_SEED: Your phone acts as an exit node for trusted friends while receiving anonymous thank-you kudos.
 *  - MODE_ZERO_TRUST: Direct encrypted phone-to-phone tunnel; coordinator only introduces peers (zero relay).
 */
class OnboardingIllustrationView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : View(context, attrs) {

    enum class Mode {
        P2P_ROUTE,
        DUAL_SEED,
        ZERO_TRUST,
    }

    private var mode: Mode = Mode.P2P_ROUTE
    private var phase: Float = 0.25f // 0..3 continuous cycle (3 regions × 1.0 each)
    private var animator: ValueAnimator? = null

    private val density = resources.displayMetrics.density
    private fun dp(v: Float): Float = v * density
    private fun sp(v: Float): Float = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, v, resources.displayMetrics)

    // Material 3 Expressive theme tokens
    private val colorPrimary = MaterialColors.getColor(this, androidx.appcompat.R.attr.colorPrimary, 0xFF335CA8.toInt())
    private val colorOnPrimary = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnPrimary, 0xFFFFFFFF.toInt())
    private val colorPrimaryContainer = MaterialColors.getColor(this, com.google.android.material.R.attr.colorPrimaryContainer, 0xFFD8E2FF.toInt())
    private val colorOnPrimaryContainer = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnPrimaryContainer, 0xFF001A41.toInt())
    private val colorTertiary = MaterialColors.getColor(this, com.google.android.material.R.attr.colorTertiary, 0xFF705575.toInt())
    private val colorTertiaryContainer = MaterialColors.getColor(this, com.google.android.material.R.attr.colorTertiaryContainer, 0xFFFAD8FD.toInt())
    private val colorOnTertiaryContainer = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnTertiaryContainer, 0xFF28132E.toInt())
    private val colorSurface = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurface, 0xFFFAF8FF.toInt())
    private val colorSurfaceContainerHigh = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainerHigh, 0xFFE9E7F0.toInt())
    private val colorOutlineVariant = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOutlineVariant, 0xFFC4C6D0.toInt())
    private val colorOnSurface = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnSurface, 0xFF1A1B20.toInt())
    private val colorOnSurfaceVariant = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnSurfaceVariant, 0xFF44474F.toInt())

    // Reusable paints & geometry (zero allocations in onDraw)
    private val bgDotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = colorOutlineVariant
        alpha = 72
    }
    private val dashedLinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = dp(1.8f)
        strokeCap = Paint.Cap.ROUND
        color = colorOutlineVariant
        alpha = 180
        pathEffect = DashPathEffect(floatArrayOf(dp(5f), dp(5f)), 0f)
    }
    private val activeLinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = dp(2.8f)
        strokeCap = Paint.Cap.ROUND
    }
    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
    }
    private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val labelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        textSize = sp(11.5f)
        isFakeBoldText = true
    }
    private val regionBadgeTextPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        textSize = sp(10.5f)
        isFakeBoldText = true
    }
    private val path = Path()
    private val rect = RectF()
    private val innerRect = RectF()
    private val tmpPt = PointF()

    private val labelYou = context.getString(R.string.onb_viz_you)
    private val labelWeb = context.getString(R.string.onb_viz_web)
    private val labelDirect = context.getString(R.string.onb_viz_direct)
    private val labelCoord = context.getString(R.string.onb_viz_coord)
    private val regionCodes = arrayOf("DE", "NL", "JP")

    fun setMode(newMode: Mode) {
        if (mode == newMode) return
        mode = newMode
        contentDescription = when (newMode) {
            Mode.P2P_ROUTE -> context.getString(R.string.onb_viz_a11y_route)
            Mode.DUAL_SEED -> context.getString(R.string.onb_viz_a11y_seed)
            Mode.ZERO_TRUST -> context.getString(R.string.onb_viz_a11y_zerotrust)
        }
        invalidate()
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        startAnimationIfAllowed()
    }

    override fun onDetachedFromWindow() {
        animator?.cancel()
        animator = null
        super.onDetachedFromWindow()
    }

    private fun startAnimationIfAllowed() {
        animator?.cancel()
        if (!ValueAnimator.areAnimatorsEnabled()) {
            phase = 0.35f
            invalidate()
            return
        }
        animator = ValueAnimator.ofFloat(0f, 3f).apply {
            duration = 9600L // 3.2s per region hop
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
            addUpdateListener {
                phase = it.animatedValue as Float
                invalidate()
            }
            start()
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        drawSubtleDotBackdrop(canvas, w, h)

        when (mode) {
            Mode.P2P_ROUTE -> drawP2PRouteScene(canvas, w, h)
            Mode.DUAL_SEED -> drawDualSeedScene(canvas, w, h)
            Mode.ZERO_TRUST -> drawZeroTrustScene(canvas, w, h)
        }
    }

    private fun drawSubtleDotBackdrop(canvas: Canvas, w: Float, h: Float) {
        val step = dp(14f)
        val r = dp(1.5f)
        var y = step
        while (y < h - step * 0.5f) {
            var x = step
            while (x < w - step * 0.5f) {
                // Soft elliptical mask so dots fade gracefully at edges
                val nx = (x - w * 0.5f) / (w * 0.46f)
                val ny = (y - h * 0.5f) / (h * 0.44f)
                if (nx * nx + ny * ny <= 1.0f) {
                    canvas.drawCircle(x, y, r, bgDotPaint)
                }
                x += step
            }
            y += step
        }
    }

    /**
     * Page 1: Your Phone -> Friend's Phone in another region (DE / NL / JP) -> Open Internet.
     */
    private fun drawP2PRouteScene(canvas: Canvas, w: Float, h: Float) {
        val activeIdx = phase.toInt().coerceIn(0, 2)
        val localT = phase - activeIdx // 0..1 within current region cycle

        val youX = w * 0.16f
        val youY = h * 0.50f

        val webX = w * 0.85f
        val webY = h * 0.50f

        val peerX = floatArrayOf(w * 0.51f, w * 0.54f, w * 0.51f)
        val peerY = floatArrayOf(h * 0.24f, h * 0.50f, h * 0.76f)
        val ctrlY1 = floatArrayOf(h * 0.26f, h * 0.42f, h * 0.74f)
        val ctrlY2 = floatArrayOf(h * 0.26f, h * 0.58f, h * 0.74f)

        // 1. Faint dashed arcs to all 3 friends & web (showing available trusted circle)
        for (i in 0..2) {
            drawQuadArc(canvas, youX, youY, (youX + peerX[i]) * 0.5f, ctrlY1[i], peerX[i], peerY[i], dashedLinePaint)
            drawQuadArc(canvas, peerX[i], peerY[i], (peerX[i] + webX) * 0.5f, ctrlY2[i], webX, webY, dashedLinePaint)
        }

        // 2. Highlighted active P2P encrypted route (Your Phone -> Active Friend -> Open Web)
        val ax = peerX[activeIdx]
        val ay = peerY[activeIdx]
        val c1x = (youX + ax) * 0.5f
        val c1y = ctrlY1[activeIdx]
        val c2x = (ax + webX) * 0.5f
        val c2y = ctrlY2[activeIdx]

        activeLinePaint.color = colorPrimary
        activeLinePaint.alpha = 225
        drawQuadArc(canvas, youX, youY, c1x, c1y, ax, ay, activeLinePaint)

        activeLinePaint.color = colorTertiary
        activeLinePaint.alpha = 215
        drawQuadArc(canvas, ax, ay, c2x, c2y, webX, webY, activeLinePaint)

        // 3. Moving glowing data packets (outbound + return) along both hops
        val pktPhase1 = (localT * 2.2f) % 1f
        val pktPhase2 = ((localT * 2.2f) + 0.5f) % 1f
        drawMovingPacket(canvas, youX, youY, c1x, c1y, ax, ay, pktPhase1, colorPrimary)
        drawMovingPacket(canvas, ax, ay, c1x, c1y, youX, youY, pktPhase2, colorPrimary)
        drawMovingPacket(canvas, ax, ay, c2x, c2y, webX, webY, (pktPhase1 + 0.25f) % 1f, colorTertiary)
        drawMovingPacket(canvas, webX, webY, c2x, c2y, ax, ay, (pktPhase2 + 0.25f) % 1f, colorTertiary)

        // 4. Tiny lock badge on the active P2P leg (You -> Friend)
        evalQuad(youX, youY, c1x, c1y, ax, ay, 0.5f, tmpPt)
        drawMiniLockBadge(canvas, tmpPt.x, tmpPt.y)

        // 5. Breathing pulse halo on the active Friend phone
        val pulse = 0.5f + 0.5f * sin(localT * 2f * PI).toFloat()
        fillPaint.color = colorPrimary
        fillPaint.alpha = (38 + 34 * (1f - pulse)).toInt()
        canvas.drawCircle(ax, ay, dp(24f + 8f * pulse), fillPaint)

        // 6. Draw all 3 Friend phones with region pills (DE / NL / JP)
        for (i in 0..2) {
            val isActive = i == activeIdx
            val scale = if (isActive) 1.08f else 0.92f
            drawPhoneNode(
                canvas = canvas,
                cx = peerX[i],
                cy = peerY[i],
                scale = scale,
                highlighted = isActive,
                badgeText = regionCodes[i],
                isTertiary = false,
            )
        }

        // 7. Draw Your Phone on the left
        drawPhoneNode(
            canvas = canvas,
            cx = youX,
            cy = youY,
            scale = 1.12f,
            highlighted = true,
            badgeText = null,
            isTertiary = false,
        )
        drawPillLabel(canvas, youX, youY + dp(40f), labelYou, colorPrimaryContainer, colorOnPrimaryContainer)

        // 8. Draw Open Internet Globe on the right
        val webPulse = 0.5f + 0.5f * cos(localT * 2f * PI).toFloat()
        drawGlobeNode(canvas, webX, webY, dp(22f), webPulse)
        drawPillLabel(canvas, webX, webY + dp(38f), labelWeb, colorTertiaryContainer, colorOnTertiaryContainer)
    }

    /**
     * Page 2: You seed open internet to friends in your circle and earn anonymous ♥ thanks.
     */
    private fun drawDualSeedScene(canvas: Canvas, w: Float, h: Float) {
        val t = (phase % 1f)
        val cx = w * 0.50f
        val cy = h * 0.50f

        val friendPts = arrayOf(
            PointF(w * 0.17f, h * 0.25f),
            PointF(w * 0.17f, h * 0.75f),
            PointF(w * 0.83f, h * 0.28f),
            PointF(w * 0.83f, h * 0.72f),
        )
        val labels = arrayOf("DE", "BR", "TR", "US")

        // Subtle expanding ripple rings around Your Phone
        for (ring in 0..1) {
            val rp = (t + ring * 0.5f) % 1f
            strokePaint.color = colorPrimary
            strokePaint.strokeWidth = dp(2f)
            strokePaint.alpha = ((1f - rp) * 95).toInt()
            canvas.drawCircle(cx, cy, dp(28f + rp * 44f), strokePaint)
        }

        // Animated arcs & flowing packets between friends and Your Phone
        for (i in friendPts.indices) {
            val fp = friendPts[i]
            val ctrlX = (fp.x + cx) * 0.5f
            val ctrlY = if (fp.y < cy) cy - dp(24f) else cy + dp(24f)

            activeLinePaint.color = if (i % 2 == 0) colorPrimary else colorTertiary
            activeLinePaint.alpha = 185
            drawQuadArc(canvas, fp.x, fp.y, ctrlX, ctrlY, cx, cy, activeLinePaint)

            val pT = (t + i * 0.23f) % 1f
            drawMovingPacket(canvas, fp.x, fp.y, ctrlX, ctrlY, cx, cy, pT, activeLinePaint.color)
            drawPhoneNode(canvas, fp.x, fp.y, 0.90f, highlighted = false, badgeText = labels[i], isTertiary = i % 2 == 1)
        }

        // Floating subtle ♥ thank-you hearts rising gently near Your Phone
        for (k in 0..2) {
            val ht = (t + k * 0.33f) % 1f
            val hx = cx + (k - 1) * dp(26f) + sin(ht * 2f * PI).toFloat() * dp(5f)
            val hy = cy - dp(26f) - ht * dp(32f)
            val alpha = (sin(ht * PI) * 230).toInt().coerceIn(0, 230)
            drawMiniHeart(canvas, hx, hy, dp(5.5f), alpha)
        }

        // Center Hero: Your Phone
        drawPhoneNode(canvas, cx, cy, 1.22f, highlighted = true, badgeText = null, isTertiary = true)
        drawPillLabel(canvas, cx, cy + dp(43f), labelYou, colorPrimaryContainer, colorOnPrimaryContainer)
    }

    /**
     * Page 3 (compact): Direct Zero-Trust P2P tunnel between You <-> Friend; Coordinator sits above with zero data relay.
     */
    private fun drawZeroTrustScene(canvas: Canvas, w: Float, h: Float) {
        val t = (phase % 1f)
        val leftX = w * 0.20f
        val rightX = w * 0.80f
        val phoneY = h * 0.62f
        val coordX = w * 0.50f
        val coordY = h * 0.22f

        // Faint dashed intro lines from Coordinator (Control Plane only)
        drawQuadArc(canvas, leftX, phoneY - dp(18f), w * 0.32f, coordY + dp(4f), coordX, coordY, dashedLinePaint)
        drawQuadArc(canvas, rightX, phoneY - dp(18f), w * 0.68f, coordY + dp(4f), coordX, coordY, dashedLinePaint)

        // Small Coordinator pill above
        drawPillLabel(canvas, coordX, coordY, labelCoord, colorSurfaceContainerHigh, colorOnSurfaceVariant)

        // Bold direct encrypted P2P line at bottom
        activeLinePaint.color = colorPrimary
        activeLinePaint.alpha = 235
        canvas.drawLine(leftX + dp(20f), phoneY, rightX - dp(20f), phoneY, activeLinePaint)

        // Bidirectional direct packets
        val x1 = leftX + dp(22f) + (rightX - leftX - dp(44f)) * t
        val x2 = rightX - dp(22f) - (rightX - leftX - dp(44f)) * ((t + 0.5f) % 1f)
        fillPaint.color = colorPrimary
        fillPaint.alpha = 255
        canvas.drawCircle(x1, phoneY, dp(4.2f), fillPaint)
        fillPaint.color = colorTertiary
        canvas.drawCircle(x2, phoneY, dp(4.2f), fillPaint)

        // Center P2P lock pill
        drawPillLabel(canvas, coordX, phoneY, labelDirect, colorPrimaryContainer, colorOnPrimaryContainer)

        // Two phones directly linked
        drawPhoneNode(canvas, leftX, phoneY, 0.96f, highlighted = true, badgeText = null, isTertiary = false)
        drawPhoneNode(canvas, rightX, phoneY, 0.96f, highlighted = true, badgeText = "DE", isTertiary = true)
    }

    private fun drawPhoneNode(
        canvas: Canvas,
        cx: Float,
        cy: Float,
        scale: Float,
        highlighted: Boolean,
        badgeText: String?,
        isTertiary: Boolean,
    ) {
        val pw = dp(28f) * scale
        val ph = dp(46f) * scale
        val outerR = dp(8f) * scale
        val pad = dp(3.5f) * scale

        rect.set(cx - pw * 0.5f, cy - ph * 0.5f, cx + pw * 0.5f, cy + ph * 0.5f)

        // Phone body
        fillPaint.color = when {
            highlighted && isTertiary -> colorTertiaryContainer
            highlighted -> colorPrimaryContainer
            else -> colorSurfaceContainerHigh
        }
        fillPaint.alpha = 255
        canvas.drawRoundRect(rect, outerR, outerR, fillPaint)

        // Crisp border
        strokePaint.color = when {
            highlighted && isTertiary -> colorTertiary
            highlighted -> colorPrimary
            else -> colorOutlineVariant
        }
        strokePaint.strokeWidth = dp(if (highlighted) 2.2f else 1.5f)
        strokePaint.alpha = 255
        canvas.drawRoundRect(rect, outerR, outerR, strokePaint)

        // Inner screen area
        innerRect.set(rect.left + pad, rect.top + pad * 1.4f, rect.right - pad, rect.bottom - pad * 1.5f)
        fillPaint.color = colorSurface
        fillPaint.alpha = if (highlighted) 235 else 190
        canvas.drawRoundRect(innerRect, outerR - pad * 0.6f, outerR - pad * 0.6f, fillPaint)

        // Top speaker notch & bottom gesture bar
        strokePaint.color = if (highlighted) colorOnPrimaryContainer else colorOnSurfaceVariant
        strokePaint.strokeWidth = dp(1.4f) * scale
        strokePaint.alpha = 150
        canvas.drawLine(cx - dp(3.5f) * scale, rect.top + pad * 0.7f, cx + dp(3.5f) * scale, rect.top + pad * 0.7f, strokePaint)
        canvas.drawLine(cx - dp(4.5f) * scale, rect.bottom - pad * 0.75f, cx + dp(4.5f) * scale, rect.bottom - pad * 0.75f, strokePaint)

        // Optional region code inside the screen (e.g., "DE", "NL", "JP")
        if (!badgeText.isNullOrBlank()) {
            regionBadgeTextPaint.color = when {
                highlighted && isTertiary -> colorTertiary
                highlighted -> colorPrimary
                else -> colorOnSurfaceVariant
            }
            val textY = innerRect.centerY() - (regionBadgeTextPaint.descent() + regionBadgeTextPaint.ascent()) * 0.5f
            canvas.drawText(badgeText, innerRect.centerX(), textY, regionBadgeTextPaint)
        } else {
            // Friendly wave/signal dot inside Your Phone
            fillPaint.color = if (isTertiary) colorTertiary else colorPrimary
            fillPaint.alpha = 255
            canvas.drawCircle(innerRect.centerX(), innerRect.centerY(), dp(4.2f) * scale, fillPaint)
        }
    }

    private fun drawGlobeNode(canvas: Canvas, cx: Float, cy: Float, radius: Float, pulse: Float) {
        // Soft outer glow
        fillPaint.color = colorTertiary
        fillPaint.alpha = (26 + 24 * pulse).toInt()
        canvas.drawCircle(cx, cy, radius + dp(6f + 3f * pulse), fillPaint)

        // Globe fill
        fillPaint.color = colorTertiaryContainer
        fillPaint.alpha = 255
        canvas.drawCircle(cx, cy, radius, fillPaint)

        // Crisp vector meridians & equator
        strokePaint.color = colorTertiary
        strokePaint.strokeWidth = dp(1.9f)
        strokePaint.alpha = 255
        canvas.drawCircle(cx, cy, radius, strokePaint)

        strokePaint.strokeWidth = dp(1.3f)
        strokePaint.alpha = 185
        canvas.drawLine(cx - radius, cy, cx + radius, cy, strokePaint)
        rect.set(cx - radius * 0.48f, cy - radius, cx + radius * 0.48f, cy + radius)
        canvas.drawOval(rect, strokePaint)
        rect.set(cx - radius * 0.88f, cy - radius * 0.52f, cx + radius * 0.88f, cy + radius * 0.52f)
        canvas.drawArc(rect, 200f, 140f, false, strokePaint)
        canvas.drawArc(rect, 20f, 140f, false, strokePaint)
    }

    private fun drawMiniLockBadge(canvas: Canvas, cx: Float, cy: Float) {
        val r = dp(10f)
        fillPaint.color = colorPrimary
        fillPaint.alpha = 255
        canvas.drawCircle(cx, cy, r, fillPaint)

        // Lock body
        fillPaint.color = colorOnPrimary
        rect.set(cx - dp(4f), cy - dp(0.5f), cx + dp(4f), cy + dp(4.5f))
        canvas.drawRoundRect(rect, dp(1.3f), dp(1.3f), fillPaint)

        // Lock shackle
        strokePaint.color = colorOnPrimary
        strokePaint.strokeWidth = dp(1.4f)
        strokePaint.alpha = 255
        rect.set(cx - dp(2.4f), cy - dp(4.2f), cx + dp(2.4f), cy + dp(0.8f))
        canvas.drawArc(rect, 180f, 180f, false, strokePaint)
    }

    private fun drawMiniHeart(canvas: Canvas, cx: Float, cy: Float, size: Float, alpha: Int) {
        fillPaint.color = colorTertiary
        fillPaint.alpha = alpha
        path.reset()
        path.moveTo(cx, cy + size * 0.65f)
        path.cubicTo(cx - size * 1.15f, cy - size * 0.05f, cx - size * 0.75f, cy - size * 1.05f, cx, cy - size * 0.35f)
        path.cubicTo(cx + size * 0.75f, cy - size * 1.05f, cx + size * 1.15f, cy - size * 0.05f, cx, cy + size * 0.65f)
        path.close()
        canvas.drawPath(path, fillPaint)
    }

    private fun drawPillLabel(canvas: Canvas, cx: Float, cy: Float, text: String, bgColor: Int, textColor: Int) {
        val padH = dp(10f)
        val pillH = dp(21f)
        val textW = labelPaint.measureText(text)
        rect.set(cx - textW * 0.5f - padH, cy - pillH * 0.5f, cx + textW * 0.5f + padH, cy + pillH * 0.5f)
        fillPaint.color = bgColor
        fillPaint.alpha = 245
        canvas.drawRoundRect(rect, pillH * 0.5f, pillH * 0.5f, fillPaint)

        labelPaint.color = textColor
        val textY = rect.centerY() - (labelPaint.descent() + labelPaint.ascent()) * 0.5f
        canvas.drawText(text, cx, textY, labelPaint)
    }

    private fun drawQuadArc(
        canvas: Canvas,
        x0: Float,
        y0: Float,
        cx: Float,
        cy: Float,
        x1: Float,
        y1: Float,
        paint: Paint,
    ) {
        path.reset()
        path.moveTo(x0, y0)
        path.quadTo(cx, cy, x1, y1)
        canvas.drawPath(path, paint)
    }

    private fun drawMovingPacket(
        canvas: Canvas,
        x0: Float,
        y0: Float,
        cx: Float,
        cy: Float,
        x1: Float,
        y1: Float,
        t: Float,
        color: Int,
    ) {
        evalQuad(x0, y0, cx, cy, x1, y1, t, tmpPt)
        // Soft halo
        fillPaint.color = color
        fillPaint.alpha = 72
        canvas.drawCircle(tmpPt.x, tmpPt.y, dp(7.5f), fillPaint)
        // Crisp bright dot
        fillPaint.alpha = 255
        canvas.drawCircle(tmpPt.x, tmpPt.y, dp(4f), fillPaint)
    }

    private fun evalQuad(x0: Float, y0: Float, cx: Float, cy: Float, x1: Float, y1: Float, t: Float, out: PointF) {
        val inv = 1f - t
        out.x = inv * inv * x0 + 2f * inv * t * cx + t * t * x1
        out.y = inv * inv * y0 + 2f * inv * t * cy + t * t * y1
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val defaultH = dp(if (mode == Mode.ZERO_TRUST) 144f else 228f).toInt()
        val w = MeasureSpec.getSize(widthMeasureSpec)
        val h = resolveSize(min(defaultH, MeasureSpec.getSize(heightMeasureSpec).takeIf { it > 0 } ?: defaultH), heightMeasureSpec)
        setMeasuredDimension(w, h)
    }
}
