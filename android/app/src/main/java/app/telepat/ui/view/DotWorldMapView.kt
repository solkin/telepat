package app.telepat.ui.view

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.util.AttributeSet
import android.util.TypedValue
import android.view.GestureDetector
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.view.animation.LinearInterpolator
import androidx.core.content.ContextCompat
import app.telepat.R
import app.telepat.data.CountryDirectory
import app.telepat.data.PeerNode
import app.telepat.ui.Haptics
import com.google.android.material.color.MaterialColors
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.min
import kotlin.math.sin

/**
 * Aspect-preserving, zoomable dot-matrix World Map View backed by real geographic landmass outlines.
 *
 * Features:
 *  - Preserves true geographic aspect ratio on narrow phones, foldables, and tablets (never stretched)
 *  - Dynamic Level-of-Detail (LOD) dot grid: zooming in reveals sharper coastlines & islands
 *  - Smooth pinch-to-zoom (1x..6.5x), drag-to-pan, double-tap zoom/reset, and crisp peer pins
 *  - Distinct styling for Trusted Circle pins (solid) vs Open Community nodes (hollow ring + core dot)
 */
class DotWorldMapView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : View(context, attrs) {

    private data class RenderedPin(
        val peer: PeerNode,
        val cx: Float,
        val cy: Float,
    )

    var onPeerSelected: ((PeerNode) -> Unit)? = null
    var onZoomChanged: ((Float) -> Unit)? = null

    private var peers: List<PeerNode> = emptyList()
    private var selectedPeerId: String? = null
    private var connectedPeerId: String? = null
    private var ownCountryCode: String? = null
    private var isSeeding: Boolean = false
    private var renderedPins: List<RenderedPin> = emptyList()

    // Camera state in normalized map coordinates [0..1] x [0..1]:
    private var zoom: Float = 1f
    private var centerU: Float = 0.5f
    private var centerV: Float = 0.5f

    // Base fitted map rect at zoom == 1f (preserves WorldLandData.MAP_ASPECT inside view bounds):
    private var baseW: Float = 0f
    private var baseH: Float = 0f

    private var pulsePhase: Float = 0f
    private var pulseAnimator: ValueAnimator? = null
    private var cameraAnimator: ValueAnimator? = null

    private val density = resources.displayMetrics.density
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val pinPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val pinStrokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 2.2f * density
    }
    private val publicRingPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 2.0f * density
    }
    private val haloPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val arcPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 2.4f * density
        strokeCap = Paint.Cap.ROUND
    }
    private val arcGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 6.5f * density
        strokeCap = Paint.Cap.ROUND
    }
    private val arcPath = Path()
    private val pillBgPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val pillTextPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 11.5f, resources.displayMetrics)
        textAlign = Paint.Align.CENTER
        isFakeBoldText = true
    }
    private val pillRect = RectF()

    private val colorDot = MaterialColors.getColor(
        this,
        com.google.android.material.R.attr.colorOutlineVariant,
        0xFF8892A0.toInt(),
    )
    private val colorPrimary = MaterialColors.getColor(
        this,
        androidx.appcompat.R.attr.colorPrimary,
        0xFF0061A4.toInt(),
    )
    private val colorTertiary = MaterialColors.getColor(
        this,
        com.google.android.material.R.attr.colorTertiary,
        0xFF006C4C.toInt(),
    )
    private val colorSurface = MaterialColors.getColor(
        this,
        com.google.android.material.R.attr.colorSurfaceContainerLow,
        0xFF191C20.toInt(),
    )
    private val colorPillBg = MaterialColors.getColor(
        this,
        com.google.android.material.R.attr.colorSurfaceInverse,
        0xFF2E3135.toInt(),
    )
    private val colorPillText = MaterialColors.getColor(
        this,
        com.google.android.material.R.attr.colorOnSurfaceInverse,
        0xFFF0F0F4.toInt(),
    )
    private val colorHigh = ContextCompat.getColor(context, R.color.quality_high)
    private val colorMed = ContextCompat.getColor(context, R.color.quality_medium)
    private val colorLow = ContextCompat.getColor(context, R.color.quality_low)

    private val scaleDetector = ScaleGestureDetector(
        context,
        object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
            override fun onScaleBegin(detector: ScaleGestureDetector): Boolean {
                cameraAnimator?.cancel()
                parent?.requestDisallowInterceptTouchEvent(true)
                return true
            }

            override fun onScale(detector: ScaleGestureDetector): Boolean {
                val factor = detector.scaleFactor
                if (!factor.isFinite() || factor <= 0f) return false
                zoomAroundScreenPoint(zoom * factor, detector.focusX, detector.focusY)
                return true
            }
        },
    )

    private val gestureDetector = GestureDetector(
        context,
        object : GestureDetector.SimpleOnGestureListener() {
            override fun onDown(e: MotionEvent): Boolean = true

            override fun onScroll(
                e1: MotionEvent?,
                e2: MotionEvent,
                distanceX: Float,
                distanceY: Float,
            ): Boolean {
                if (zoom <= 1.02f || baseW <= 0f || baseH <= 0f) return false
                cameraAnimator?.cancel()
                parent?.requestDisallowInterceptTouchEvent(true)
                centerU += distanceX / (baseW * zoom)
                centerV += distanceY / (baseH * zoom)
                clampCamera()
                recomputePins()
                invalidate()
                return true
            }

            override fun onDoubleTap(e: MotionEvent): Boolean {
                Haptics.tick(this@DotWorldMapView)
                if (zoom > 1.8f) {
                    animateCameraTo(1f, 0.5f, 0.5f)
                } else {
                    val targetU = screenXToU(e.x)
                    val targetV = screenYToV(e.y)
                    animateCameraTo(2.8f, targetU, targetV)
                }
                return true
            }

            override fun onSingleTapConfirmed(e: MotionEvent): Boolean {
                val hitRadius = 30f * density
                val hit = renderedPins
                    .map { it to hypot((it.cx - e.x).toDouble(), (it.cy - e.y).toDouble()).toFloat() }
                    .filter { it.second <= hitRadius }
                    .minByOrNull { it.second }
                    ?.first
                if (hit != null) {
                    Haptics.select(this@DotWorldMapView)
                    onPeerSelected?.invoke(hit.peer)
                    performClick()
                    return true
                }
                return false
            }
        },
    )

    init {
        isClickable = true
        dotPaint.color = colorDot
        dotPaint.alpha = 160
        pinStrokePaint.color = colorSurface
        pillBgPaint.color = colorPillBg
        pillTextPaint.color = colorPillText
    }

    fun setData(
        peers: List<PeerNode>,
        selectedPeerId: String?,
        connectedPeerId: String?,
        ownCountryCode: String? = this.ownCountryCode,
        isSeeding: Boolean = this.isSeeding,
    ) {
        this.peers = peers
        this.selectedPeerId = selectedPeerId
        this.connectedPeerId = connectedPeerId
        this.ownCountryCode = ownCountryCode
        this.isSeeding = isSeeding
        recomputePins()
        updatePulseState()
        invalidate()
    }

    fun zoomIn() {
        Haptics.tick(this)
        animateCameraTo((zoom * 1.65f).coerceAtMost(MAX_ZOOM), centerU, centerV)
    }

    fun zoomOut() {
        Haptics.tick(this)
        val next = (zoom / 1.65f).coerceAtLeast(MIN_ZOOM)
        if (next <= 1.05f) {
            animateCameraTo(1f, 0.5f, 0.5f)
        } else {
            animateCameraTo(next, centerU, centerV)
        }
    }

    fun resetView() {
        Haptics.tick(this)
        animateCameraTo(1f, 0.5f, 0.5f)
    }

    fun focusOnPeer(peer: PeerNode, targetZoom: Float = 2.6f) {
        val geo = CountryDirectory.geoFor(peer.countryCode)
        animateCameraTo(targetZoom.coerceIn(MIN_ZOOM, MAX_ZOOM), geo.normX, geo.normY)
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        updatePulseState()
    }

    override fun onDetachedFromWindow() {
        pulseAnimator?.cancel()
        pulseAnimator = null
        cameraAnimator?.cancel()
        cameraAnimator = null
        super.onDetachedFromWindow()
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        computeBaseRect()
        clampCamera()
        recomputePins()
    }

    private fun computeBaseRect() {
        val availW = (width - paddingLeft - paddingRight).toFloat().coerceAtLeast(1f)
        val availH = (height - paddingTop - paddingBottom).toFloat().coerceAtLeast(1f)
        val viewAspect = availW / availH
        if (viewAspect > WorldLandData.MAP_ASPECT) {
            // Wide device (tablet / foldable): preserve geographic aspect ratio, never stretch horizontally!
            baseH = availH
            baseW = availH * WorldLandData.MAP_ASPECT
        } else {
            baseW = availW
            baseH = availW / WorldLandData.MAP_ASPECT
        }
    }

    private fun viewportCenterX(): Float = paddingLeft + (width - paddingLeft - paddingRight) / 2f
    private fun viewportCenterY(): Float = paddingTop + (height - paddingTop - paddingBottom) / 2f

    private fun uToScreenX(u: Float): Float = viewportCenterX() + (u - centerU) * baseW * zoom
    private fun vToScreenY(v: Float): Float = viewportCenterY() + (v - centerV) * baseH * zoom
    private fun screenXToU(sx: Float): Float =
        if (baseW <= 0f) 0.5f else centerU + (sx - viewportCenterX()) / (baseW * zoom)
    private fun screenYToV(sy: Float): Float =
        if (baseH <= 0f) 0.5f else centerV + (sy - viewportCenterY()) / (baseH * zoom)

    private fun zoomAroundScreenPoint(newZoom: Float, focusX: Float, focusY: Float) {
        val clamped = newZoom.coerceIn(MIN_ZOOM, MAX_ZOOM)
        val uBefore = screenXToU(focusX)
        val vBefore = screenYToV(focusY)
        zoom = clamped
        if (baseW > 0f && baseH > 0f) {
            centerU = uBefore - (focusX - viewportCenterX()) / (baseW * zoom)
            centerV = vBefore - (focusY - viewportCenterY()) / (baseH * zoom)
        }
        clampCamera()
        recomputePins()
        onZoomChanged?.invoke(zoom)
        invalidate()
    }

    private fun clampCamera() {
        val availW = (width - paddingLeft - paddingRight).toFloat().coerceAtLeast(1f)
        val availH = (height - paddingTop - paddingBottom).toFloat().coerceAtLeast(1f)
        val scaledW = baseW * zoom
        val scaledH = baseH * zoom

        centerU = if (scaledW <= availW) {
            0.5f
        } else {
            val halfVisibleU = (availW / 2f) / scaledW
            centerU.coerceIn(halfVisibleU, 1f - halfVisibleU)
        }

        centerV = if (scaledH <= availH) {
            0.5f
        } else {
            val halfVisibleV = (availH / 2f) / scaledH
            centerV.coerceIn(halfVisibleV, 1f - halfVisibleV)
        }
    }

    private fun animateCameraTo(targetZoom: Float, targetU: Float, targetV: Float) {
        cameraAnimator?.cancel()
        val startZoom = zoom
        val startU = centerU
        val startV = centerV
        val endZoom = targetZoom.coerceIn(MIN_ZOOM, MAX_ZOOM)
        cameraAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 260L
            interpolator = DecelerateInterpolator()
            addUpdateListener { anim ->
                val t = anim.animatedValue as Float
                zoom = startZoom + (endZoom - startZoom) * t
                centerU = startU + (targetU - startU) * t
                centerV = startV + (targetV - startV) * t
                clampCamera()
                recomputePins()
                onZoomChanged?.invoke(zoom)
                invalidate()
            }
            start()
        }
    }

    private fun updatePulseState() {
        val hasOwnLoc = !ownCountryCode.isNullOrBlank() && !ownCountryCode.equals("ZZ", ignoreCase = true)
        val shouldPulse = isAttachedToWindow &&
            ((isSeeding && hasOwnLoc) || ((connectedPeerId != null || selectedPeerId != null) && peers.isNotEmpty()))
        if (shouldPulse && pulseAnimator == null) {
            pulseAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
                duration = 2_200L
                repeatCount = ValueAnimator.INFINITE
                interpolator = LinearInterpolator()
                addUpdateListener {
                    pulsePhase = it.animatedValue as Float
                    invalidate()
                }
                start()
            }
        } else if (!shouldPulse && pulseAnimator != null) {
            pulseAnimator?.cancel()
            pulseAnimator = null
        }
    }

    private fun recomputePins() {
        if (baseW <= 0f || baseH <= 0f) return

        val byCountryCount = mutableMapOf<String, Int>()
        renderedPins = peers.map { peer ->
            val geo = CountryDirectory.geoFor(peer.countryCode)
            val dupIdx = byCountryCount.getOrDefault(geo.code, 0)
            byCountryCount[geo.code] = dupIdx + 1
            // Deterministic circular fan-out in screen dp if multiple peers share one country.
            val jitterPx = if (dupIdx == 0) 0f else (12f + ((dupIdx - 1) / 6) * 10f) * density
            val angle = (dupIdx - 1) * (Math.PI / 3.0)
            val jx = if (dupIdx == 0) 0f else (cos(angle) * jitterPx).toFloat()
            val jy = if (dupIdx == 0) 0f else (sin(angle) * jitterPx).toFloat()
            val cx = uToScreenX(geo.normX) + jx
            val cy = vToScreenY(geo.normY) + jy
            RenderedPin(peer, cx, cy)
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        if (baseW <= 0f || baseH <= 0f) {
            computeBaseRect()
            clampCamera()
            recomputePins()
        }
        if (baseW <= 0f || baseH <= 0f) return

        val leftBound = paddingLeft.toFloat()
        val topBound = paddingTop.toFloat()
        val rightBound = (width - paddingRight).toFloat()
        val bottomBound = (height - paddingBottom).toFloat()

        canvas.save()
        canvas.clipRect(leftBound, topBound, rightBound, bottomBound)

        // 1. Draw real-geography dot-matrix world continents at zoom-appropriate LOD.
        val lod = WorldLandData.lodIndexForZoom(zoom)
        val dots = WorldLandData.getDotsForLod(lod)
        val screenStep = WorldLandData.stepUForLod(lod) * baseW * zoom
        val dotRadius = (screenStep * 0.27f).coerceIn(1.1f * density, 2.7f * density)

        val marginPx = dotRadius * 2f
        val minVisU = screenXToU(leftBound - marginPx)
        val maxVisU = screenXToU(rightBound + marginPx)
        val minVisV = screenYToV(topBound - marginPx)
        val maxVisV = screenYToV(bottomBound + marginPx)

        val vcx = viewportCenterX()
        val vcy = viewportCenterY()
        val scaleX = baseW * zoom
        val scaleY = baseH * zoom

        var i = 0
        while (i < dots.size) {
            val u = dots[i]
            val v = dots[i + 1]
            i += 2
            if (u < minVisU || u > maxVisU || v < minVisV || v > maxVisV) continue
            val sx = vcx + (u - centerU) * scaleX
            val sy = vcy + (v - centerV) * scaleY
            canvas.drawCircle(sx, sy, dotRadius, dotPaint)
        }

        // 1.5. Draw own location dot (+ pulsing share beacon) and live Bezier connection arc.
        val ownCode = ownCountryCode?.takeIf { it.length == 2 && !it.equals("ZZ", ignoreCase = true) }
        var ownX = Float.NaN
        var ownY = Float.NaN
        if (ownCode != null) {
            val ownGeo = CountryDirectory.geoFor(ownCode)
            ownX = uToScreenX(ownGeo.normX)
            ownY = vToScreenY(ownGeo.normY)
        }

        val connectedPin = connectedPeerId?.let { cid -> renderedPins.firstOrNull { it.peer.peerId == cid } }
        if (connectedPin != null && !ownX.isNaN() && !ownY.isNaN()) {
            val dx = connectedPin.cx - ownX
            val dy = connectedPin.cy - ownY
            val dist = hypot(dx.toDouble(), dy.toDouble()).toFloat()
            if (dist > 14f * density) {
                val lift = (dist * 0.24f).coerceIn(18f * density, 64f * density)
                val ctrlX = (ownX + connectedPin.cx) / 2f
                val ctrlY = min(ownY, connectedPin.cy) - lift

                arcPath.reset()
                arcPath.moveTo(ownX, ownY)
                arcPath.quadTo(ctrlX, ctrlY, connectedPin.cx, connectedPin.cy)

                arcGlowPaint.color = colorPrimary
                arcGlowPaint.alpha = 46
                canvas.drawPath(arcPath, arcGlowPaint)

                arcPaint.color = colorPrimary
                arcPaint.alpha = 210
                canvas.drawPath(arcPath, arcPaint)

                // Traveling luminous pulse along the quadratic Bezier curve.
                val t = pulsePhase
                val inv = 1f - t
                val px = inv * inv * ownX + 2f * inv * t * ctrlX + t * t * connectedPin.cx
                val py = inv * inv * ownY + 2f * inv * t * ctrlY + t * t * connectedPin.cy
                haloPaint.color = colorPrimary
                haloPaint.alpha = 110
                canvas.drawCircle(px, py, 6.5f * density, haloPaint)
                pinPaint.color = colorPrimary
                canvas.drawCircle(px, py, 3.4f * density, pinPaint)
            }
        }

        if (!ownX.isNaN() && !ownY.isNaN() &&
            ownX >= leftBound - 24f * density && ownX <= rightBound + 24f * density &&
            ownY >= topBound - 24f * density && ownY <= bottomBound + 24f * density
        ) {
            val selfColor = if (isSeeding) colorTertiary else colorPrimary
            if (isSeeding) {
                val beaconR = 6f * density + pulsePhase * 18f * density
                haloPaint.color = selfColor
                haloPaint.alpha = ((1f - pulsePhase) * 105).toInt().coerceIn(0, 255)
                canvas.drawCircle(ownX, ownY, beaconR, haloPaint)
            }
            pinPaint.color = selfColor
            canvas.drawCircle(ownX, ownY, 5.2f * density, pinPaint)
            canvas.drawCircle(ownX, ownY, 5.2f * density, pinStrokePaint)
        }

        // 2. Draw peer pins (unselected first, selected/connected on top).
        val ordered = renderedPins.sortedBy {
            when (it.peer.peerId) {
                connectedPeerId -> 2
                selectedPeerId -> 1
                else -> 0
            }
        }

        var highlighted: RenderedPin? = null
        for (pin in ordered) {
            if (pin.cx < leftBound - 28f * density || pin.cx > rightBound + 28f * density ||
                pin.cy < topBound - 28f * density || pin.cy > bottomBound + 28f * density
            ) {
                continue
            }
            val isConnected = pin.peer.peerId == connectedPeerId
            val isSelected = pin.peer.peerId == selectedPeerId
            val pinColor = when {
                !pin.peer.isConnectable -> colorDot
                pin.peer.qualityPct >= 80 -> colorHigh
                pin.peer.qualityPct >= 50 -> colorMed
                pin.peer.qualityPct > 0 -> colorLow
                else -> colorPrimary
            }

            if (isConnected || isSelected) {
                highlighted = pin
                val maxR = (if (isConnected) 24f else 18f) * density
                val radius = 7f * density + pulsePhase * (maxR - 7f * density)
                haloPaint.color = pinColor
                haloPaint.alpha = ((1f - pulsePhase) * (if (isConnected) 120 else 75)).toInt().coerceIn(0, 255)
                canvas.drawCircle(pin.cx, pin.cy, radius, haloPaint)
            }

            val r = (if (isConnected || isSelected) 7.2f else 5.2f) * density
            if (pin.peer.isPublic) {
                pinPaint.color = colorSurface
                canvas.drawCircle(pin.cx, pin.cy, r, pinPaint)
                publicRingPaint.color = pinColor
                canvas.drawCircle(pin.cx, pin.cy, r, publicRingPaint)
                pinPaint.color = pinColor
                canvas.drawCircle(pin.cx, pin.cy, r * 0.42f, pinPaint)
            } else {
                pinPaint.color = pinColor
                canvas.drawCircle(pin.cx, pin.cy, r, pinPaint)
                canvas.drawCircle(pin.cx, pin.cy, r, pinStrokePaint)
            }
        }

        // 3. Draw crisp floating pill label for the highlighted peer.
        highlighted?.let { pin ->
            val label = if (pin.peer.isConnectable) {
                "${pin.peer.flagEmoji} ${pin.peer.name} • ${pin.peer.qualityPct}%"
            } else {
                "${pin.peer.flagEmoji} ${pin.peer.name}"
            }
            val textW = pillTextPaint.measureText(label)
            val padH = 10f * density
            val pillH = 22f * density
            val pillW = textW + padH * 2f
            val clampedX = pin.cx.coerceIn(leftBound + pillW / 2f + 4f * density, rightBound - pillW / 2f - 4f * density)
            val drawAbove = pin.cy > topBound + pillH + 20f * density
            val top = if (drawAbove) pin.cy - 13f * density - pillH else pin.cy + 13f * density
            pillRect.set(clampedX - pillW / 2f, top, clampedX + pillW / 2f, top + pillH)
            canvas.drawRoundRect(pillRect, pillH / 2f, pillH / 2f, pillBgPaint)
            val fm = pillTextPaint.fontMetrics
            val textY = pillRect.centerY() - (fm.ascent + fm.descent) / 2f
            canvas.drawText(label, pillRect.centerX(), textY, pillTextPaint)
        }

        canvas.restore()
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (event.pointerCount >= 2 || zoom > 1.02f) {
            parent?.requestDisallowInterceptTouchEvent(true)
        }
        val scaleHandled = scaleDetector.onTouchEvent(event)
        val gestureHandled = gestureDetector.onTouchEvent(event)
        if (event.actionMasked == MotionEvent.ACTION_UP || event.actionMasked == MotionEvent.ACTION_CANCEL) {
            parent?.requestDisallowInterceptTouchEvent(false)
        }
        return scaleHandled || gestureHandled || super.onTouchEvent(event)
    }

    override fun performClick(): Boolean = super.performClick()

    companion object {
        const val MIN_ZOOM = 1.0f
        const val MAX_ZOOM = 6.5f
    }
}
