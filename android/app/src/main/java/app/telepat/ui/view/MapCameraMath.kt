package app.telepat.ui.view

import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min

/**
 * Pure geographic camera & Bezier geometry helpers shared by map views.
 * Coordinates (u, v) live in normalized equirectangular map space [0..1] x [0..1].
 */
object MapCameraMath {

    data class Point(val u: Float, val v: Float)

    data class BaseRect(val width: Float, val height: Float)

    data class Camera(
        val zoom: Float,
        val centerU: Float,
        val centerV: Float,
    )

    data class QuadControl(val cx: Float, val cy: Float)

    fun computeBaseRect(availW: Float, availH: Float, mapAspect: Float): BaseRect {
        val w = availW.coerceAtLeast(1f)
        val h = availH.coerceAtLeast(1f)
        val aspect = mapAspect.coerceAtLeast(0.1f)
        return if (w / h > aspect) {
            BaseRect(width = h * aspect, height = h)
        } else {
            BaseRect(width = w, height = w / aspect)
        }
    }

    fun clampCamera(
        zoom: Float,
        centerU: Float,
        centerV: Float,
        availW: Float,
        availH: Float,
        baseW: Float,
        baseH: Float,
        minZoom: Float = 1f,
        maxZoom: Float = 6.5f,
    ): Camera {
        val z = zoom.coerceIn(minZoom, maxZoom)
        val w = availW.coerceAtLeast(1f)
        val h = availH.coerceAtLeast(1f)
        val scaledW = baseW * z
        val scaledH = baseH * z

        val clampedU = if (scaledW <= w) {
            0.5f
        } else {
            val halfVisU = (w / 2f) / scaledW
            centerU.coerceIn(halfVisU, 1f - halfVisU)
        }
        val clampedV = if (scaledH <= h) {
            0.5f
        } else {
            val halfVisV = (h / 2f) / scaledH
            centerV.coerceIn(halfVisV, 1f - halfVisV)
        }
        return Camera(z, clampedU, clampedV)
    }

    /**
     * Computes a camera framing all [points] comfortably inside a viewport of [availW] × [availH],
     * reserving asymmetric vertical headroom ([padTopFrac] for arched Bezier curves/labels and
     * [padBottomFrac] for floating bottom pills) and clamping inside map bounds.
     */
    fun fitPoints(
        points: List<Point>,
        availW: Float,
        availH: Float,
        mapAspect: Float,
        minZoom: Float = 1.0f,
        maxZoom: Float = 3.6f,
        singlePointZoom: Float = 2.6f,
        padHorizontalFrac: Float = 0.16f,
        padTopFrac: Float = 0.22f,
        padBottomFrac: Float = 0.26f,
    ): Camera {
        val w = availW.coerceAtLeast(1f)
        val h = availH.coerceAtLeast(1f)
        val base = computeBaseRect(w, h, mapAspect)

        if (points.isEmpty()) {
            return clampCamera(minZoom, 0.5f, 0.5f, w, h, base.width, base.height, minZoom, maxZoom)
        }

        var minU = Float.POSITIVE_INFINITY
        var maxU = Float.NEGATIVE_INFINITY
        var minV = Float.POSITIVE_INFINITY
        var maxV = Float.NEGATIVE_INFINITY
        for (p in points) {
            val u = p.u.coerceIn(0f, 1f)
            val v = p.v.coerceIn(0f, 1f)
            if (u < minU) minU = u
            if (u > maxU) maxU = u
            if (v < minV) minV = v
            if (v > maxV) maxV = v
        }

        val spanU = (maxU - minU).coerceAtLeast(0f)
        val spanV = (maxV - minV).coerceAtLeast(0f)
        val midU = (minU + maxU) / 2f
        val midV = (minV + maxV) / 2f

        val usableFracW = (1f - 2f * padHorizontalFrac).coerceIn(0.2f, 0.95f)
        val usableFracH = (1f - padTopFrac - padBottomFrac).coerceIn(0.2f, 0.95f)

        val rawZoom = if (spanU < 0.002f && spanV < 0.002f) {
            singlePointZoom
        } else {
            // Minimum visual span prevents extreme over-zoom when two countries are close neighbors.
            val effSpanU = max(spanU, 0.06f)
            val effSpanV = max(spanV, 0.06f)
            val zoomX = (w * usableFracW) / (base.width * effSpanU)
            val zoomY = (h * usableFracH) / (base.height * effSpanV)
            min(zoomX, zoomY)
        }

        val zoom = rawZoom.coerceIn(minZoom, maxZoom)
        // Shift centerV slightly downward so the midpoint sits inside the clear zone above bottom pill.
        val verticalBiasPx = (padBottomFrac - padTopFrac) * h * 0.5f
        val biasedCenterV = midV + verticalBiasPx / (base.height * zoom)

        return clampCamera(
            zoom = zoom,
            centerU = midU,
            centerV = biasedCenterV,
            availW = w,
            availH = h,
            baseW = base.width,
            baseH = base.height,
            minZoom = minZoom,
            maxZoom = maxZoom,
        )
    }

    /**
     * Computes a quadratic Bezier control point that always bends smoothly away from the chord
     * (never collapsing to a straight line even on nearly vertical or short local links).
     */
    fun curvedArcControl(
        fromX: Float,
        fromY: Float,
        toX: Float,
        toY: Float,
        minLiftPx: Float,
        maxLiftPx: Float,
        curvature: Float = 0.26f,
    ): QuadControl {
        val dx = toX - fromX
        val dy = toY - fromY
        val dist = hypot(dx.toDouble(), dy.toDouble()).toFloat().coerceAtLeast(1f)
        var nx = -dy / dist
        var ny = dx / dist
        // Prefer arching upward on screen (negative Y); for nearly vertical chords arch consistently rightward.
        if (abs(ny) >= 0.22f) {
            if (ny > 0f) {
                nx = -nx
                ny = -ny
            }
        } else if (nx < 0f) {
            nx = -nx
            ny = -ny
        }
        val lift = (dist * curvature).coerceIn(minLiftPx, maxLiftPx)
        return QuadControl(
            cx = (fromX + toX) / 2f + nx * lift,
            cy = (fromY + toY) / 2f + ny * lift,
        )
    }
}
