package app.telepat.ui.view

import app.telepat.data.CountryDirectory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.abs

class WorldLandDataTest {

    @Test
    fun lodDensityIncreasesStrictlyWithZoom() {
        val counts = (0 until WorldLandData.LOD_STEPS_U.size).map { lod ->
            val pts = WorldLandData.getDotsForLod(lod)
            assertTrue("LOD $lod must have even u,v pairs", pts.size % 2 == 0)
            var i = 0
            while (i < pts.size) {
                assertTrue("u in [0,1]", pts[i] in 0f..1f)
                assertTrue("v in [0,1]", pts[i + 1] in 0f..1f)
                i += 2
            }
            pts.size / 2
        }
        assertTrue("LOD0 should have substantial land dots", counts[0] in 250..1200)
        for (i in 1 until counts.size) {
            assertTrue(
                "LOD $i (${counts[i]}) must be denser than LOD ${i - 1} (${counts[i - 1]})",
                counts[i] > counts[i - 1] * 2,
            )
        }
    }

    @Test
    fun majorCitiesFallOnLandAndOceansAreEmpty() {
        val pts = WorldLandData.getDotsForLod(2)
        val stepU = WorldLandData.stepUForLod(2)
        val stepV = stepU * WorldLandData.MAP_ASPECT

        fun hasLandNear(lat: Float, lon: Float): Boolean {
            val u = WorldLandData.lonToU(lon)
            val v = WorldLandData.latToV(lat)
            var i = 0
            while (i < pts.size) {
                if (abs(pts[i] - u) <= stepU * 1.2f && abs(pts[i + 1] - v) <= stepV * 1.2f) {
                    return true
                }
                i += 2
            }
            return false
        }

        // Real capitals / landmasses across all inhabited continents
        val landPoints = listOf(
            "Berlin" to (52.5f to 13.4f),
            "London" to (51.5f to -0.1f),
            "Moscow" to (55.75f to 37.6f),
            "Tokyo" to (35.7f to 139.7f),
            "New York" to (40.7f to -74.0f),
            "Sydney" to (-33.8f to 151.2f),
            "Sao Paulo" to (-23.5f to -46.6f),
            "Delhi" to (28.6f to 77.2f),
            "Cairo" to (30.0f to 31.2f),
            "Reykjavik" to (64.9f to -19.0f),
        )
        for ((name, coords) in landPoints) {
            assertTrue("Expected $name (${coords.first}, ${coords.second}) to be on land", hasLandNear(coords.first, coords.second))
        }

        // Open oceans MUST have no land dots
        val oceanPoints = listOf(
            "Mid-Atlantic" to (25f to -40f),
            "Central Pacific" to (0f to -140f),
            "Indian Ocean" to (-25f to 80f),
        )
        for ((name, coords) in oceanPoints) {
            assertTrue("Expected $name to be water", !hasLandNear(coords.first, coords.second))
        }
    }

    @Test
    fun countryDirectoryIncludesObservedRegions() {
        assertEquals("DK", CountryDirectory.geoFor("dk").code)
        assertEquals("IN", CountryDirectory.geoFor("IN").code)
        assertEquals("DE", CountryDirectory.geoFor("DE").code)
        assertEquals("🇩🇰", CountryDirectory.flagFor("DK"))
        assertEquals("🇮🇳", CountryDirectory.flagFor("IN"))
        assertTrue(CountryDirectory.geoFor("JP").normX > CountryDirectory.geoFor("DE").normX)
        assertTrue(CountryDirectory.geoFor("DE").normX > CountryDirectory.geoFor("US").normX)
    }
}
