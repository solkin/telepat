package app.telepat.ui.view

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.util.AttributeSet
import android.util.TypedValue
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.animation.DecelerateInterpolator
import android.view.animation.LinearInterpolator
import androidx.core.content.ContextCompat
import app.telepat.R
import app.telepat.data.ConnectedClientInfo
import app.telepat.data.CountryDirectory
import app.telepat.ui.Haptics
import com.google.android.material.color.MaterialColors
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.sin

/**
 * Compact, auto-framing incoming-connections mini-map for the Share tab.
 *
 * Shows ONLY your own pulsing emerald beacon and currently connected guests with gracefully curved
 * quadratic Bezier arcs and luminous packets flowing FROM each guest TO you.
 *
 * Scroll-safe: never intercepts vertical scroll gestures inside NestedScrollView; supports crisp
 * single-tap selection on guest pins (with haptic feedback).
 */
class IncomingMapView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : View(context, attrs) {

    private data class PlottedGuest(
        val client: ConnectedClientInfo,
        val cx: Float,
        val cy: Float,
        val index: Int,
    )

    var onClientSelected: ((String?) -> Unit)? = null

    private var ownCountryCode: String? = null
    private var clients: List<ConnectedClientInfo> = emptyList()
    private var selectedPeerId: String? = null

    private var camera = MapCameraMath.Camera(zoom = 1f, centerU = 0.5f, centerV = 0.5f)
    private var baseRect = MapCameraMath.BaseRect(0f, 0f)
    private var hasInitialFrame = false
    private var lastFramingKey: String = ""

    private var plottedGuests: List<PlottedGuest> = emptyList()
    private var ownX = Float.NaN
    private var ownY = Float.NaN

    private var animPhase = 0f
    private var pulseAnimator: ValueAnimator? = null
    private var cameraAnimator: ValueAnimator? = null
    private var viewVisible = true

    private val density = resources.displayMetrics.density
    private val touchSlop = ViewConfiguration.get(context).scaledTouchSlop.toFloat()
    private var downX = 0f
    private var downY = 0f

    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val pinPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val pinStrokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 2.0f * density
    }
    private val publicRingPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 2.0f * density
    }
    private val haloPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val arcPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val arcGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val arcPath = Path()
    private val pillBgPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val pillTextPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 11f, resources.displayMetrics)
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
    private val colorHost = ContextCompat.getColor(context, R.color.heatmap_l4)
    private val colorHostSoft = ContextCompat.getColor(context, R.color.heatmap_l2)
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

    init {
        isClickable = true
        dotPaint.color = colorDot
        dotPaint.alpha = 155
        pinStrokePaint.color = colorSurface
        pillBgPaint.color = colorPillBg
        pillTextPaint.color = colorPillText
    }

    fun setData(
        ownCountryCode: String?,
        clients: List<ConnectedClientInfo>,
        selectedPeerId: String?,
    ) {
        this.ownCountryCode = ownCountryCode
        this.clients = clients
        this.selectedPeerId = selectedPeerId

        val framingKey = buildFramingKey(ownCountryCode, clients)
        if (framingKey != lastFramingKey) {
            lastFramingKey = framingKey
            refitCamera(animate = hasInitialFrame)
        } else {
            recomputePositions()
            invalidate()
        }
        updateAnimationState()
    }

    private fun isKnownCountry(code: String?): Boolean {
        val c = code?.trim()?.uppercase() ?: return false
        return c.length == 2 && c != "ZZ" && c.all { it in 'A'..'Z' }
    }

    private fun buildFramingKey(own: String?, list: List<ConnectedClientInfo>): String {
        val ownNorm = own?.trim()?.uppercase().orEmpty()
        val guestCountries = list.mapNotNull { cl ->
            cl.countryCode.trim().uppercase().takeIf { isKnownCountry(it) }
        }.distinct().sorted()
        return "$ownNorm|${guestCountries.joinToString(",")}"
    }

    private fun collectFramingPoints(): List<MapCameraMath.Point> {
        val pts = mutableListOf<MapCameraMath.Point>()
        if (isKnownCountry(ownCountryCode)) {
            val g = CountryDirectory.geoFor(ownCountryCode!!)
            pts.add(MapCameraMath.Point(g.normX, g.normY))
        }
        val seen = mutableSetOf<String>()
        for (cl in clients) {
            val code = cl.countryCode.trim().uppercase()
            if (isKnownCountry(code) && seen.add(code)) {
                val g = CountryDirectory.geoFor(code)
                pts.add(MapCameraMath.Point(g.normX, g.normY))
            }
        }
        return pts
    }

    private fun refitCamera(animate: Boolean) {
        val availW = (width - paddingLeft - paddingRight).toFloat()
        val availH = (height - paddingTop - paddingBottom).toFloat()
        if (availW <= 1f || availH <= 1f) return

        baseRect = MapCameraMath.computeBaseRect(availW, availH, WorldLandData.MAP_ASPECT)
        val target = MapCameraMath.fitPoints(
            points = collectFramingPoints(),
            availW = availW,
            availH = availH,
            mapAspect = WorldLandData.MAP_ASPECT,
            minZoom = MIN_ZOOM,
            maxZoom = MAX_ZOOM,
            singlePointZoom = SINGLE_POINT_ZOOM,
            padHorizontalFrac = 0.16f,
            padTopFrac = 0.24f,
            padBottomFrac = 0.32f, // Leaves generous breathing room for bottom floating speed pill
        )
        hasInitialFrame = true
        if (!animate) {
            cameraAnimator?.cancel()
            camera = target
            recomputePositions()
            invalidate()
            return
        }
        animateCameraTo(target)
    }

    private fun animateCameraTo(target: MapCameraMath.Camera) {
        cameraAnimator?.cancel()
        val start = camera
        if (hypot((target.centerU - start.centerU).toDouble(), (target.centerV - start.centerV).toDouble()) < 0.002 &&
            kotlin.math.abs(target.zoom - start.zoom) < 0.02f
        ) {
            camera = target
            recomputePositions()
            invalidate()
            return
        }
        val availW = (width - paddingLeft - paddingRight).toFloat().coerceAtLeast(1f)
        val availH = (height - paddingTop - paddingBottom).toFloat().coerceAtLeast(1f)
        cameraAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 380L
            interpolator = DecelerateInterpolator()
            addUpdateListener { anim ->
                val t = anim.animatedValue as Float
                camera = MapCameraMath.clampCamera(
                    zoom = start.zoom + (target.zoom - start.zoom) * t,
                    centerU = start.centerU + (target.centerU - start.centerU) * t,
                    centerV = start.centerV + (target.centerV - start.centerV) * t,
                    availW = availW,
                    availH = availH,
                    baseW = baseRect.width,
                    baseH = baseRect.height,
                    minZoom = MIN_ZOOM,
                    maxZoom = MAX_ZOOM,
                )
                recomputePositions()
                invalidate()
            }
            start()
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        viewVisible = isShown
        updateAnimationState()
    }

    override fun onDetachedFromWindow() {
        pulseAnimator?.cancel()
        pulseAnimator = null
        cameraAnimator?.cancel()
        cameraAnimator = null
        super.onDetachedFromWindow()
    }

    override fun onVisibilityAggregated(isVisible: Boolean) {
        super.onVisibilityAggregated(isVisible)
        viewVisible = isVisible
        updateAnimationState()
    }

    private fun updateAnimationState() {
        val hasContent = isKnownCountry(ownCountryCode) || clients.any { isKnownCountry(it.countryCode) }
        val shouldAnimate = isAttachedToWindow && viewVisible && hasContent
        if (shouldAnimate && pulseAnimator == null) {
            pulseAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
                duration = 2_400L
                repeatCount = ValueAnimator.INFINITE
                interpolator = LinearInterpolator()
                addUpdateListener {
                    animPhase = it.animatedValue as Float
                    invalidate()
                }
                start()
            }
        } else if (!shouldAnimate && pulseAnimator != null) {
            pulseAnimator?.cancel()
            pulseAnimator = null
        }
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        refitCamera(animate = false)
    }

    private fun viewportCenterX(): Float = paddingLeft + (width - paddingLeft - paddingRight) / 2f
    private fun viewportCenterY(): Float = paddingTop + (height - paddingTop - paddingBottom) / 2f
    private fun uToScreenX(u: Float): Float = viewportCenterX() + (u - camera.centerU) * baseRect.width * camera.zoom
    private fun vToScreenY(v: Float): Float = viewportCenterY() + (v - camera.centerV) * baseRect.height * camera.zoom
    private fun screenXToU(sx: Float): Float =
        if (baseRect.width <= 0f) 0.5f else camera.centerU + (sx - viewportCenterX()) / (baseRect.width * camera.zoom)
    private fun screenYToV(sy: Float): Float =
        if (baseRect.height <= 0f) 0.5f else camera.centerV + (sy - viewportCenterY()) / (baseRect.height * camera.zoom)

    private fun recomputePositions() {
        if (baseRect.width <= 0f || baseRect.height <= 0f) return

        val ownCode = ownCountryCode?.trim()?.uppercase()?.takeIf { isKnownCountry(it) }
        if (ownCode != null) {
            val ownGeo = CountryDirectory.geoFor(ownCode)
            ownX = uToScreenX(ownGeo.normX)
            ownY = vToScreenY(ownGeo.normY)
        } else {
            ownX = Float.NaN
            ownY = Float.NaN
        }

        val byCountryCount = mutableMapOf<String, Int>()
        val result = mutableListOf<PlottedGuest>()
        clients.forEachIndexed { idx, cl ->
            val code = cl.countryCode.trim().uppercase()
            if (!isKnownCountry(code)) return@forEachIndexed
            val geo = CountryDirectory.geoFor(code)
            val dupIdx = byCountryCount.getOrDefault(code, 0)
            byCountryCount[code] = dupIdx + 1

            val sameAsOwn = (ownCode != null && code == ownCode)
            val (jx, jy) = if (sameAsOwn) {
                // Fan guests in your own country cleanly around your beacon so a curved mini-arc is visible.
                val radiusPx = (28f + (dupIdx / 6) * 14f) * density
                val angle = -Math.PI * 0.78 + dupIdx * (Math.PI / 2.6)
                (cos(angle) * radiusPx).toFloat() to (sin(angle) * radiusPx).toFloat()
            } else if (dupIdx > 0) {
                val radiusPx = (14f + ((dupIdx - 1) / 6) * 10f) * density
                val angle = (dupIdx - 1) * (Math.PI / 3.0)
                (cos(angle) * radiusPx).toFloat() to (sin(angle) * radiusPx).toFloat()
            } else {
                0f to 0f
            }

            result.add(
                PlottedGuest(
                    client = cl,
                    cx = uToScreenX(geo.normX) + jx,
                    cy = vToScreenY(geo.normY) + jy,
                    index = idx,
                )
            )
        }
        plottedGuests = result
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        if (baseRect.width <= 0f || baseRect.height <= 0f) {
            refitCamera(animate = false)
        }
        if (baseRect.width <= 0f || baseRect.height <= 0f) return

        val leftBound = paddingLeft.toFloat()
        val topBound = paddingTop.toFloat()
        val rightBound = (width - paddingRight).toFloat()
        val bottomBound = (height - paddingBottom).toFloat()

        canvas.save()
        canvas.clipRect(leftBound, topBound, rightBound, bottomBound)

        // 1. Real-geography dot-matrix continents at zoom-appropriate LOD.
        val lod = WorldLandData.lodIndexForZoom(camera.zoom)
        val dots = WorldLandData.getDotsForLod(lod)
        val screenStep = WorldLandData.stepUForLod(lod) * baseRect.width * camera.zoom
        val dotRadius = (screenStep * 0.27f).coerceIn(1.05f * density, 2.5f * density)

        val marginPx = dotRadius * 2f
        val minVisU = screenXToU(leftBound - marginPx)
        val maxVisU = screenXToU(rightBound + marginPx)
        val minVisV = screenYToV(topBound - marginPx)
        val maxVisV = screenYToV(bottomBound + marginPx)

        val vcx = viewportCenterX()
        val vcy = viewportCenterY()
        val scaleX = baseRect.width * camera.zoom
        val scaleY = baseRect.height * camera.zoom

        var i = 0
        while (i < dots.size) {
            val u = dots[i]
            val v = dots[i + 1]
            i += 2
            if (u < minVisU || u > maxVisU || v < minVisV || v > maxVisV) continue
            val sx = vcx + (u - camera.centerU) * scaleX
            val sy = vcy + (v - camera.centerV) * scaleY
            canvas.drawCircle(sx, sy, dotRadius, dotPaint)
        }

        // 2. Curved animated quadratic Bezier arcs flowing FROM each guest -> TO your beacon.
        val hasOwn = !ownX.isNaN() && !ownY.isNaN()
        if (hasOwn && plottedGuests.isNotEmpty()) {
            val orderedArcs = plottedGuests.sortedBy { it.client.peerId == selectedPeerId }
            for (guest in orderedArcs) {
                val isSelected = guest.client.peerId == selectedPeerId
                val hasSelection = selectedPeerId != null
                val dimmed = hasSelection && !isSelected

                val ctrl = MapCameraMath.curvedArcControl(
                    fromX = guest.cx,
                    fromY = guest.cy,
                    toX = ownX,
                    toY = ownY,
                    minLiftPx = 16f * density,
                    maxLiftPx = 56f * density,
                )

                arcPath.reset()
                arcPath.moveTo(guest.cx, guest.cy)
                arcPath.quadTo(ctrl.cx, ctrl.cy, ownX, ownY)

                val arcColor = if (guest.client.isPublic) colorHost else colorPrimary

                arcGlowPaint.color = arcColor
                arcGlowPaint.strokeWidth = (if (isSelected) 7.5f else 5.5f) * density
                arcGlowPaint.alpha = when {
                    isSelected -> 68
                    dimmed -> 18
                    else -> 42
                }
                canvas.drawPath(arcPath, arcGlowPaint)

                arcPaint.color = arcColor
                arcPaint.strokeWidth = (if (isSelected) 2.8f else 2.1f) * density
                arcPaint.alpha = when {
                    isSelected -> 240
                    dimmed -> 85
                    else -> 195
                }
                canvas.drawPath(arcPath, arcPaint)

                // Luminous packet flowing smoothly along the curved Bezier path (guest -> you).
                if (!dimmed) {
                    val t = (animPhase + guest.index * 0.27f) % 1f
                    val inv = 1f - t
                    val px = inv * inv * guest.cx + 2f * inv * t * ctrl.cx + t * t * ownX
                    val py = inv * inv * guest.cy + 2f * inv * t * ctrl.cy + t * t * ownY

                    haloPaint.color = arcColor
                    haloPaint.alpha = if (isSelected) 135 else 100
                    canvas.drawCircle(px, py, (if (isSelected) 6.5f else 5.2f) * density, haloPaint)

                    pinPaint.color = arcColor
                    canvas.drawCircle(px, py, (if (isSelected) 3.4f else 2.7f) * density, pinPaint)
                }
            }
        }

        // 3. Guest pins (Friends = solid primary dot; Community = hollow ring + core).
        var highlightedGuest: PlottedGuest? = null
        val orderedPins = plottedGuests.sortedBy { it.client.peerId == selectedPeerId }
        for (guest in orderedPins) {
            val isSelected = guest.client.peerId == selectedPeerId
            if (isSelected) highlightedGuest = guest
            val pinColor = if (guest.client.isPublic) colorHost else colorPrimary

            if (isSelected) {
                val rPulse = 6f * density + animPhase * 15f * density
                haloPaint.color = pinColor
                haloPaint.alpha = ((1f - animPhase) * 115).toInt().coerceIn(0, 255)
                canvas.drawCircle(guest.cx, guest.cy, rPulse, haloPaint)
            }

            val r = (if (isSelected) 6.8f else 5.2f) * density
            if (guest.client.isPublic) {
                pinPaint.color = colorSurface
                canvas.drawCircle(guest.cx, guest.cy, r, pinPaint)
                publicRingPaint.color = pinColor
                canvas.drawCircle(guest.cx, guest.cy, r, publicRingPaint)
                pinPaint.color = pinColor
                canvas.drawCircle(guest.cx, guest.cy, r * 0.42f, pinPaint)
            } else {
                pinPaint.color = pinColor
                canvas.drawCircle(guest.cx, guest.cy, r, pinPaint)
                canvas.drawCircle(guest.cx, guest.cy, r, pinStrokePaint)
            }
        }

        // 4. Your own pulsing emerald beacon (drawn on top as the hub of incoming arcs).
        if (hasOwn) {
            val outerR = 7f * density + animPhase * 20f * density
            haloPaint.color = colorHostSoft
            haloPaint.alpha = ((1f - animPhase) * 130).toInt().coerceIn(0, 255)
            canvas.drawCircle(ownX, ownY, outerR, haloPaint)

            val innerPhase = (animPhase + 0.5f) % 1f
            val innerR = 7f * density + innerPhase * 16f * density
            haloPaint.color = colorHost
            haloPaint.alpha = ((1f - innerPhase) * 90).toInt().coerceIn(0, 255)
            canvas.drawCircle(ownX, ownY, innerR, haloPaint)

            pinPaint.color = colorHost
            canvas.drawCircle(ownX, ownY, 6.2f * density, pinPaint)
            canvas.drawCircle(ownX, ownY, 6.2f * density, pinStrokePaint)
        }

        // 5. Crisp floating pill for the selected guest (or the sole guest if only 1 connected).
        val pillGuest = highlightedGuest ?: plottedGuests.singleOrNull()
        pillGuest?.let { g ->
            val name = g.client.displayName.ifBlank { g.client.countryDisplayName }
            val shortName = if (name.length > 16) name.take(15) + "…" else name
            val label = "${g.client.flagEmoji} $shortName"
            val textW = pillTextPaint.measureText(label)
            val padH = 9f * density
            val pillH = 21f * density
            val pillW = textW + padH * 2f
            val clampedX = g.cx.coerceIn(leftBound + pillW / 2f + 6f * density, rightBound - pillW / 2f - 6f * density)
            val preferAbove = g.cy > topBound + pillH + 18f * density
            // Reserve bottom 44dp for the floating horizontal speed pill.
            val maxBottomY = bottomBound - 46f * density - pillH
            val top = if (preferAbove) {
                (g.cy - 12f * density - pillH).coerceAtLeast(topBound + 6f * density)
            } else {
                (g.cy + 12f * density).coerceAtMost(maxBottomY.coerceAtLeast(topBound + 6f * density))
            }
            pillRect.set(clampedX - pillW / 2f, top, clampedX + pillW / 2f, top + pillH)
            canvas.drawRoundRect(pillRect, pillH / 2f, pillH / 2f, pillBgPaint)
            val fm = pillTextPaint.fontMetrics
            val textY = pillRect.centerY() - (fm.ascent + fm.descent) / 2f
            canvas.drawText(label, pillRect.centerX(), textY, pillTextPaint)
        }

        canvas.restore()
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                downX = event.x
                downY = event.y
                return true
            }
            MotionEvent.ACTION_UP -> {
                val moved = hypot((event.x - downX).toDouble(), (event.y - downY).toDouble()).toFloat()
                if (moved <= touchSlop && plottedGuests.isNotEmpty()) {
                    val hitRadius = 28f * density
                    val hit = plottedGuests
                        .map { it to hypot((it.cx - event.x).toDouble(), (it.cy - event.y).toDouble()).toFloat() }
                        .filter { it.second <= hitRadius }
                        .minByOrNull { it.second }
                        ?.first
                    if (hit != null) {
                        Haptics.tick(this)
                        val next = if (selectedPeerId == hit.client.peerId) null else hit.client.peerId
                        onClientSelected?.invoke(next)
                        performClick()
                        return true
                    } else if (selectedPeerId != null) {
                        Haptics.tick(this)
                        onClientSelected?.invoke(null)
                        performClick()
                        return true
                    }
                }
            }
        }
        return super.onTouchEvent(event)
    }

    override fun performClick(): Boolean = super.performClick()

    companion object {
        const val MIN_ZOOM = 1.0f
        const val MAX_ZOOM = 3.6f
        const val SINGLE_POINT_ZOOM = 2.5f
    }
}
