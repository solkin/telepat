package app.telepat.ui.view

import app.telepat.data.CountryDirectory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.abs

class MapCameraMathTest {

    private val mapAspect = WorldLandData.MAP_ASPECT
    private val phoneW = 900f
    private val phoneH = 480f

    @Test
    fun `empty points returns full world camera`() {
        val cam = MapCameraMath.fitPoints(
            points = emptyList(),
            availW = phoneW,
            availH = phoneH,
            mapAspect = mapAspect,
        )
        assertEquals(1.0f, cam.zoom, 0.001f)
        assertEquals(0.5f, cam.centerU, 0.001f)
        assertEquals(0.5f, cam.centerV, 0.001f)
    }

    @Test
    fun `single point zooms in cleanly and keeps point visible above bottom pill`() {
        val de = CountryDirectory.geoFor("DE")
        val cam = MapCameraMath.fitPoints(
            points = listOf(MapCameraMath.Point(de.normX, de.normY)),
            availW = phoneW,
            availH = phoneH,
            mapAspect = mapAspect,
            singlePointZoom = 2.5f,
        )
        assertEquals(2.5f, cam.zoom, 0.01f)
        val base = MapCameraMath.computeBaseRect(phoneW, phoneH, mapAspect)
        val sx = phoneW / 2f + (de.normX - cam.centerU) * base.width * cam.zoom
        val sy = phoneH / 2f + (de.normY - cam.centerV) * base.height * cam.zoom
        assertTrue("Host X should be comfortably inside viewport ($sx)", sx in 80f..(phoneW - 80f))
        assertTrue("Host Y should be in clear zone above bottom pill ($sy)", sy in 60f..(phoneH * 0.78f))
    }

    @Test
    fun `same country duplicates frame like single point without NaN or infinite zoom`() {
        val ind = CountryDirectory.geoFor("IN")
        val p = MapCameraMath.Point(ind.normX, ind.normY)
        val cam = MapCameraMath.fitPoints(
            points = listOf(p, p, p),
            availW = phoneW,
            availH = phoneH,
            mapAspect = mapAspect,
            singlePointZoom = 2.5f,
        )
        assertTrue(cam.zoom.isFinite())
        assertEquals(2.5f, cam.zoom, 0.01f)
    }

    @Test
    fun `regional guests zoom tighter than transcontinental guests and all stay in clear zone`() {
        val ind = CountryDirectory.geoFor("IN")
        val ru = CountryDirectory.geoFor("RU")
        val us = CountryDirectory.geoFor("US")
        val jp = CountryDirectory.geoFor("JP")

        val regional = MapCameraMath.fitPoints(
            points = listOf(
                MapCameraMath.Point(ind.normX, ind.normY),
                MapCameraMath.Point(ru.normX, ru.normY),
            ),
            availW = phoneW,
            availH = phoneH,
            mapAspect = mapAspect,
        )
        val global = MapCameraMath.fitPoints(
            points = listOf(
                MapCameraMath.Point(ind.normX, ind.normY),
                MapCameraMath.Point(us.normX, us.normY),
                MapCameraMath.Point(jp.normX, jp.normY),
            ),
            availW = phoneW,
            availH = phoneH,
            mapAspect = mapAspect,
        )
        assertTrue("Regional zoom (${regional.zoom}) should be tighter than global (${global.zoom})", regional.zoom > global.zoom)

        val base = MapCameraMath.computeBaseRect(phoneW, phoneH, mapAspect)
        for (geo in listOf(ind, ru)) {
            val sx = phoneW / 2f + (geo.normX - regional.centerU) * base.width * regional.zoom
            val sy = phoneH / 2f + (geo.normY - regional.centerV) * base.height * regional.zoom
            assertTrue("Regional X in viewport: $sx", sx in 20f..(phoneW - 20f))
            assertTrue("Regional Y above bottom pill: $sy", sy in 20f..(phoneH * 0.85f))
        }
    }

    @Test
    fun `edge countries clamp camera inside normalized map bounds`() {
        val nz = CountryDirectory.geoFor("NZ")
        val cam = MapCameraMath.fitPoints(
            points = listOf(MapCameraMath.Point(nz.normX, nz.normY)),
            availW = phoneW,
            availH = phoneH,
            mapAspect = mapAspect,
        )
        val base = MapCameraMath.computeBaseRect(phoneW, phoneH, mapAspect)
        val halfVisU = (phoneW / 2f) / (base.width * cam.zoom)
        val halfVisV = (phoneH / 2f) / (base.height * cam.zoom)
        assertTrue(cam.centerU <= 1f - halfVisU + 0.001f)
        assertTrue(cam.centerV <= 1f - halfVisV + 0.001f)
    }

    @Test
    fun `curvedArcControl always produces non-collinear curve for horizontal vertical and short links`() {
        // Horizontal: arches upward (cy < midY)
        val hCtrl = MapCameraMath.curvedArcControl(100f, 200f, 400f, 200f, minLiftPx = 30f, maxLiftPx = 100f)
        assertEquals(250f, hCtrl.cx, 0.01f)
        assertTrue("Horizontal arc must arch upward (cy=${hCtrl.cy})", hCtrl.cy < 170f)

        // Vertical: arches cleanly sideways instead of collapsing flat onto x=200
        val vCtrl = MapCameraMath.curvedArcControl(200f, 100f, 200f, 360f, minLiftPx = 30f, maxLiftPx = 100f)
        assertTrue("Vertical arc must bend horizontally (cx=${vCtrl.cx})", abs(vCtrl.cx - 200f) >= 30f)

        // Short local link: still enforces minLiftPx curvature
        val sCtrl = MapCameraMath.curvedArcControl(200f, 200f, 230f, 210f, minLiftPx = 32f, maxLiftPx = 100f)
        val midX = 215f
        val midY = 205f
        val offset = kotlin.math.hypot((sCtrl.cx - midX).toDouble(), (sCtrl.cy - midY).toDouble())
        assertEquals(32.0, offset, 0.5)
    }
}
