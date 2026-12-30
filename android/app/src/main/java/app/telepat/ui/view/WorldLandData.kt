package app.telepat.ui.view

import kotlin.math.ceil
import kotlin.math.floor

/**
 * Compact real-geography landmass polygons (simplified Natural Earth coordinates in degrees lon/lat)
 * for accurate offline dot-matrix rendering with dynamic Level-of-Detail (LOD) as the user zooms in.
 *
 * Projection: Equirectangular lon ∈ [-180, 180], lat ∈ [-58, 78] (excludes Antarctica).
 */
internal object WorldLandData {

    const val MIN_LON = -180f
    const val MAX_LON = 180f
    const val MIN_LAT = -58f
    const val MAX_LAT = 78f
    const val LON_SPAN = MAX_LON - MIN_LON // 360f
    const val LAT_SPAN = MAX_LAT - MIN_LAT // 136f

    // Clean visual aspect ratio for habitable world (lon 360° vs lat 136° with gentle mid-latitude balance).
    const val MAP_ASPECT = 2.15f

    fun lonToU(lon: Float): Float = ((lon - MIN_LON) / LON_SPAN).coerceIn(0f, 1f)
    fun latToV(lat: Float): Float = ((MAX_LAT - lat) / LAT_SPAN).coerceIn(0f, 1f)
    fun uToLon(u: Float): Float = MIN_LON + u * LON_SPAN
    fun vToLat(v: Float): Float = MAX_LAT - v * LAT_SPAN

    private class LandPoly(val pts: FloatArray) {
        val minLon: Float
        val maxLon: Float
        val minLat: Float
        val maxLat: Float

        init {
            var x0 = Float.POSITIVE_INFINITY
            var x1 = Float.NEGATIVE_INFINITY
            var y0 = Float.POSITIVE_INFINITY
            var y1 = Float.NEGATIVE_INFINITY
            var i = 0
            while (i < pts.size) {
                val x = pts[i]
                val y = pts[i + 1]
                if (x < x0) x0 = x
                if (x > x1) x1 = x
                if (y < y0) y0 = y
                if (y > y1) y1 = y
                i += 2
            }
            minLon = x0
            maxLon = x1
            minLat = y0
            maxLat = y1
        }

        fun contains(lon: Float, lat: Float): Boolean {
            if (lon < minLon || lon > maxLon || lat < minLat || lat > maxLat) return false
            var inside = false
            val n = pts.size / 2
            var j = n - 1
            for (i in 0 until n) {
                val xi = pts[i * 2]
                val yi = pts[i * 2 + 1]
                val xj = pts[j * 2]
                val yj = pts[j * 2 + 1]
                val intersects = ((yi > lat) != (yj > lat)) &&
                    (lon < (xj - xi) * (lat - yi) / (yj - yi + 1e-9f) + xi)
                if (intersects) inside = !inside
                j = i
            }
            return inside
        }
    }

    // Simplified real-world landmass outlines (pairs of lon, lat in degrees).
    private val polygons: List<LandPoly> = listOf(
        // North & Central America (mainland)
        LandPoly(
            floatArrayOf(
                -168f, 65.5f, -162f, 70f, -156f, 71.3f, -141f, 69.8f, -133f, 69.5f, -124f, 69.5f,
                -110f, 68.5f, -95f, 69f, -83f, 66.5f, -88f, 62f, -94f, 60f, -91f, 57f, -82f, 55f,
                -79f, 52f, -77f, 56f, -78f, 62f, -66f, 60f, -60f, 56f, -55.5f, 52f, -61f, 49.5f,
                -66f, 49f, -64f, 46f, -60f, 45.5f, -66f, 44.5f, -70f, 42f, -74f, 40.5f, -75.5f, 35.5f,
                -80.5f, 32f, -80f, 25.5f, -82.5f, 26f, -83.5f, 29.5f, -89.5f, 29.5f, -95f, 29f,
                -97.5f, 26f, -97f, 21f, -94f, 18.5f, -90.5f, 21f, -87f, 21.3f, -88.3f, 16f,
                -83.5f, 15f, -83.5f, 10.5f, -79.5f, 9f, -77.5f, 8.5f, -78.5f, 7.5f, -81.5f, 8.5f,
                -85.5f, 10.5f, -89.5f, 13.5f, -93.5f, 15.5f, -100f, 17f, -105.5f, 20f, -109.5f, 25.5f,
                -114f, 31f, -110f, 23f, -113f, 27f, -117f, 32.5f, -120.5f, 34.5f, -122.5f, 38f,
                -124.5f, 42f, -124.5f, 48.5f, -128f, 51f, -131f, 54.5f, -136f, 58f, -141f, 60f,
                -151f, 60.5f, -157f, 56.5f, -163f, 55f, -160f, 59f, -166f, 60f, -165f, 63f,
            )
        ),
        // Baffin Island & Canadian Arctic Archipelago (main blocks)
        LandPoly(
            floatArrayOf(
                -84f, 71f, -76f, 73f, -66f, 69.5f, -62f, 66.5f, -66f, 62.5f, -73f, 64f, -78f, 67f,
            )
        ),
        LandPoly(
            floatArrayOf(
                -118f, 72f, -105f, 73f, -100f, 70f, -110f, 69f, -118f, 70f,
            )
        ),
        LandPoly(
            floatArrayOf(
                -94f, 76f, -80f, 77.5f, -74f, 76f, -82f, 74f, -92f, 74.5f,
            )
        ),
        // Greenland
        LandPoly(
            floatArrayOf(
                -52f, 60f, -44f, 59.8f, -38f, 65f, -22f, 70f, -18f, 76f, -25f, 78f,
                -52f, 78f, -68f, 76.5f, -57f, 73f, -53f, 68f, -52f, 63.5f,
            )
        ),
        // Iceland
        LandPoly(
            floatArrayOf(
                -24.2f, 65.5f, -21.5f, 66.4f, -15.5f, 66.2f, -13.5f, 64.9f, -18.5f, 63.5f, -22.8f, 64f,
            )
        ),
        // Cuba & Hispaniola
        LandPoly(
            floatArrayOf(
                -84.8f, 22f, -81.5f, 23.2f, -76.5f, 21.4f, -74.2f, 20.1f, -77.5f, 19.9f, -82.5f, 21.7f,
            )
        ),
        LandPoly(
            floatArrayOf(
                -74.2f, 18.5f, -71.5f, 19.9f, -68.4f, 18.6f, -71.5f, 17.7f,
            )
        ),
        // South America
        LandPoly(
            floatArrayOf(
                -78f, 9f, -75.5f, 11f, -71.5f, 12f, -67f, 10.5f, -61.5f, 10.5f, -53f, 5.5f,
                -49f, 0f, -44f, -2.5f, -38.5f, -3.5f, -34.8f, -7f, -38.5f, -13f, -39.5f, -19f,
                -41f, -22.5f, -48.5f, -26f, -52.5f, -33.5f, -56.5f, -35f, -58f, -38.5f, -63f, -40.5f,
                -65.5f, -44.5f, -67.5f, -48.5f, -69f, -52.5f, -66.5f, -55f, -71f, -55.5f, -75f, -51.5f,
                -74.5f, -45f, -73.5f, -39f, -71.5f, -31f, -70.5f, -23f, -71.5f, -17.5f, -76.5f, -14f,
                -81.2f, -5f, -80f, -1f, -78.5f, 3.5f,
            )
        ),
        // Great Britain
        LandPoly(
            floatArrayOf(
                -5.5f, 50.1f, -1.5f, 50.7f, 1.7f, 51.3f, 1.7f, 52.8f, 0f, 53.6f, -1.5f, 55.5f,
                -2f, 57.6f, -3.2f, 58.6f, -5.2f, 58.4f, -5.8f, 56.5f, -4.8f, 54.8f, -3.5f, 53.3f,
                -5.1f, 51.8f, -3.5f, 51.2f,
            )
        ),
        // Ireland
        LandPoly(
            floatArrayOf(
                -10.2f, 51.7f, -8f, 51.8f, -6.1f, 52.3f, -5.7f, 54.4f, -7.5f, 55.3f, -9.8f, 54.2f, -10.1f, 52.8f,
            )
        ),
        // Continental Europe + Asia (Eurasia)
        LandPoly(
            floatArrayOf(
                // Western Europe (Iberia -> France -> Benelux -> Denmark)
                -9.3f, 38.7f, -9.2f, 42.9f, -2f, 43.4f, -4.6f, 48.4f, -1.5f, 49.5f, 2f, 51f,
                4.8f, 53f, 8.5f, 54f, 8.2f, 57.2f, 10.6f, 57.7f, 10.8f, 54.5f, 14.5f, 54f,
                19f, 54.6f, 21f, 56f, 24f, 57.5f, 24.5f, 59.5f, 28.5f, 60f,
                // Scandinavia (Finland -> Sweden -> Norway -> Kola)
                21.5f, 61.5f, 24.5f, 65.5f, 20.5f, 63.8f, 18.5f, 60f, 16f, 56.2f, 13f, 55.5f,
                11.2f, 59f, 8f, 58f, 5.2f, 60.5f, 6.5f, 63f, 11.5f, 65.5f, 15.5f, 68.5f,
                21f, 70.2f, 28f, 71f, 32f, 69.5f, 40f, 67.5f, 41f, 64.5f,
                // Northern Russia & Siberia Arctic coast
                44f, 66.5f, 54f, 68.5f, 60f, 69.5f, 68f, 72.5f, 73f, 72.5f, 82f, 73.5f,
                95f, 76f, 105f, 77.5f, 114f, 74f, 128f, 73f, 141f, 72.5f, 158f, 70.5f,
                172f, 69.5f, 179.5f, 66.5f, 175f, 62.5f, 166f, 60f,
                // Kamchatka & Far East Russia
                162f, 56f, 156.5f, 51f, 155.5f, 56f, 160f, 60f, 151f, 59.5f, 141f, 58.5f,
                136f, 54.5f, 141f, 52.5f, 140f, 48f, 135.5f, 43.5f, 131f, 42.5f,
                // Korea & China
                129f, 38.5f, 129.3f, 35.1f, 126.5f, 34.8f, 126f, 38f, 124f, 40f, 121.5f, 39f,
                118f, 39f, 122.5f, 37.2f, 119.5f, 35f, 121.8f, 31f, 121f, 27.5f, 117.5f, 23.5f,
                113f, 22f, 109.5f, 20.5f,
                // Southeast Asia & Malay Peninsula
                106.5f, 20.5f, 109.2f, 13f, 106.5f, 9.5f, 104.5f, 10.5f, 101f, 13.5f, 100f, 10f,
                103.5f, 5f, 103.8f, 1.3f, 101f, 2.5f, 99f, 8.5f, 98f, 15f, 94.5f, 16.5f, 91.5f, 22f,
                // India & Pakistan
                88f, 21.8f, 85f, 19.5f, 80.5f, 15.5f, 79.8f, 10f, 77.5f, 8.1f, 74.8f, 13f,
                72.8f, 19f, 70f, 21.5f, 68.5f, 23.5f, 66.5f, 25f, 61.5f, 25.2f,
                // Persian Gulf & Arabian Peninsula
                56.5f, 26.8f, 50f, 30f, 48.5f, 29.5f, 51f, 25.5f, 55.5f, 25.5f, 59.5f, 22.5f,
                55f, 17f, 48f, 14f, 43.5f, 12.7f, 40f, 19f, 35.5f, 28f, 34.5f, 29.5f,
                // Levant & Anatolia
                32.5f, 31.2f, 35.2f, 32.5f, 36f, 36.5f, 31f, 36.5f, 27f, 37.5f, 26.5f, 40.5f,
                29f, 41.2f, 36f, 41.5f, 41.5f, 41.6f, 40f, 43.5f, 37f, 45f, 34f, 45.2f,
                31f, 46.5f, 28.5f, 43.5f, 27.5f, 41.5f,
                // Greece, Balkans, Italy, Mediterranean coast back to Iberia
                25.5f, 40.5f, 23.5f, 37.8f, 22f, 36.8f, 20f, 39.5f, 19f, 42f, 14f, 45.5f,
                12.5f, 44.5f, 15.5f, 42f, 18.2f, 40.2f, 16f, 38f, 13.5f, 41f, 10.5f, 43.8f,
                7.5f, 43.7f, 3.2f, 43f, 1.5f, 41f, -0.5f, 38f, -5.5f, 36f, -8.8f, 37f,
            )
        ),
        // Africa
        LandPoly(
            floatArrayOf(
                -5.8f, 35.8f, 3f, 36.8f, 10.8f, 37f, 11.5f, 33f, 15.5f, 32.5f, 20f, 31.2f,
                25f, 31.5f, 32.5f, 31.2f, 34.5f, 27.5f, 37.5f, 21f, 43.2f, 12.2f, 48.5f, 11.3f,
                51.2f, 11.8f, 49f, 6.5f, 42f, -1f, 39.5f, -7f, 40.5f, -14.5f, 35.5f, -20.5f,
                32.8f, -26.5f, 28.5f, -32.5f, 20f, -34.8f, 18.2f, -33.5f, 15f, -26.5f, 12f, -17f,
                13f, -12f, 11.5f, -5f, 9f, 0.5f, 9.5f, 4f, 4.5f, 4.5f, 1f, 6f, -4f, 5.2f,
                -8f, 4.5f, -13.5f, 9f, -16.8f, 12.5f, -17.5f, 14.8f, -16.2f, 20.5f, -13.5f, 27.5f,
                -9.8f, 31f,
            )
        ),
        // Madagascar
        LandPoly(
            floatArrayOf(
                49.3f, -12f, 50.4f, -15.5f, 48.5f, -21f, 47f, -25.1f, 44.2f, -25.2f, 43.5f, -21.5f, 45.2f, -16f,
            )
        ),
        // Sri Lanka
        LandPoly(
            floatArrayOf(
                80f, 9.8f, 81.8f, 7.6f, 80.7f, 6f, 79.8f, 7.2f,
            )
        ),
        // Japan (Honshu + Kyushu + Hokkaido)
        LandPoly(
            floatArrayOf(
                130f, 31.3f, 131.8f, 33f, 135.5f, 34f, 139.8f, 35.2f, 141.8f, 38.5f, 141.5f, 41.3f,
                139.8f, 40.5f, 138.8f, 37.5f, 136.5f, 36.8f, 133f, 35.5f, 130.5f, 33.8f,
            )
        ),
        LandPoly(
            floatArrayOf(
                140.2f, 41.6f, 142.5f, 42.2f, 145.5f, 43.4f, 144.2f, 44.8f, 141.8f, 45.4f, 140.2f, 43.2f,
            )
        ),
        // Sakhalin
        LandPoly(
            floatArrayOf(
                142f, 46.5f, 143.5f, 49f, 143.2f, 54f, 141.8f, 53.5f, 141.8f, 48.5f,
            )
        ),
        // Taiwan
        LandPoly(
            floatArrayOf(
                120.2f, 22.1f, 121.5f, 22.8f, 121.9f, 25.2f, 120.6f, 24.4f,
            )
        ),
        // Philippines (Luzon + Mindanao)
        LandPoly(
            floatArrayOf(
                120.2f, 14.2f, 122.6f, 14f, 122.5f, 18.4f, 120.5f, 18.4f, 119.8f, 16f,
            )
        ),
        LandPoly(
            floatArrayOf(
                122.2f, 7f, 125.5f, 6f, 126.4f, 8.8f, 124.2f, 9.6f, 122.8f, 8.2f,
            )
        ),
        // Sumatra
        LandPoly(
            floatArrayOf(
                95.3f, 5.5f, 99.5f, 3.2f, 104.5f, -1.5f, 105.8f, -5.8f, 103.5f, -5.3f, 99.5f, -1f, 96.5f, 3f,
            )
        ),
        // Java
        LandPoly(
            floatArrayOf(
                105.5f, -6.2f, 111f, -6.7f, 114.4f, -7.8f, 114f, -8.7f, 108.5f, -7.8f, 105.4f, -6.9f,
            )
        ),
        // Borneo
        LandPoly(
            floatArrayOf(
                109.2f, 1.5f, 114.5f, 4.5f, 117.5f, 6.8f, 118.8f, 4.8f, 117.8f, 0.5f, 116f, -3.6f,
                111.5f, -3.2f, 109.5f, -1.5f,
            )
        ),
        // Sulawesi
        LandPoly(
            floatArrayOf(
                119f, -5.5f, 122.5f, -4.5f, 122f, -1f, 125f, 1.5f, 121f, 1f, 119f, -2f,
            )
        ),
        // New Guinea
        LandPoly(
            floatArrayOf(
                131f, -1.2f, 136f, -1.8f, 141f, -2.6f, 147.5f, -6.5f, 150.5f, -10.3f, 147f, -9.6f,
                142f, -9f, 138f, -7.5f, 133.5f, -4f,
            )
        ),
        // Australia
        LandPoly(
            floatArrayOf(
                113.5f, -22f, 122f, -17.5f, 129f, -14.5f, 136.5f, -12.2f, 137f, -15.5f, 141f, -16f,
                142.5f, -10.8f, 145.5f, -15.5f, 150.5f, -22.5f, 153.6f, -28f, 151.3f, -34f,
                149.8f, -37.5f, 144.5f, -38.5f, 138.5f, -35.5f, 133f, -32.5f, 125f, -33f,
                118f, -35f, 115f, -34.2f, 114f, -27.5f,
            )
        ),
        // Tasmania
        LandPoly(
            floatArrayOf(
                144.7f, -40.8f, 148.3f, -41f, 147.2f, -43.5f, 145.2f, -42.5f,
            )
        ),
        // New Zealand (North + South Islands)
        LandPoly(
            floatArrayOf(
                172.8f, -34.5f, 175.8f, -36.5f, 178.4f, -37.8f, 175.5f, -41.4f, 173.8f, -39.2f,
            )
        ),
        LandPoly(
            floatArrayOf(
                172.6f, -40.8f, 174.2f, -41.6f, 171f, -45.5f, 167.2f, -46.5f, 166.5f, -45.2f, 170.5f, -42.5f,
            )
        ),
    )

    // Predefined LOD grid steps in normalized [0..1] map coordinates.
    // Higher zoom selects finer LOD so coastlines and islands gain sharp detail.
    val LOD_STEPS_U = floatArrayOf(
        0.0155f, // LOD 0 (1.0x..1.6x) ~64x30 dots
        0.0095f, // LOD 1 (1.6x..2.8x) ~105x49 dots
        0.0056f, // LOD 2 (2.8x..4.4x) ~178x83 dots
        0.0036f, // LOD 3 (4.4x..6.5x) ~277x129 dots
    )

    private val lodCache = arrayOfNulls<FloatArray>(LOD_STEPS_U.size)

    fun lodIndexForZoom(zoom: Float): Int = when {
        zoom >= 4.4f -> 3
        zoom >= 2.8f -> 2
        zoom >= 1.6f -> 1
        else -> 0
    }

    /**
     * Returns packed [u0, v0, u1, v1, ...] normalized land dots for the requested LOD level.
     * Built lazily and cached for lock-free 60/120 fps rendering.
     */
    fun getDotsForLod(lod: Int): FloatArray {
        val idx = lod.coerceIn(0, LOD_STEPS_U.lastIndex)
        lodCache[idx]?.let { return it }
        synchronized(this) {
            lodCache[idx]?.let { return it }
            val stepU = LOD_STEPS_U[idx]
            // Equal physical dot spacing on screen given MAP_ASPECT.
            val stepV = stepU * MAP_ASPECT
            val cols = floor(1f / stepU).toInt()
            val rows = floor(1f / stepV).toInt()
            val buf = ArrayList<Float>((cols * rows) / 2)
            for (r in 0..rows) {
                val v = r * stepV + stepV * 0.5f
                if (v >= 1f) break
                val lat = vToLat(v)
                for (c in 0..cols) {
                    val u = c * stepU + stepU * 0.5f
                    if (u >= 1f) break
                    val lon = uToLon(u)
                    if (isLand(lon, lat)) {
                        buf.add(u)
                        buf.add(v)
                    }
                }
            }
            val arr = FloatArray(buf.size)
            for (i in buf.indices) arr[i] = buf[i]
            lodCache[idx] = arr
            return arr
        }
    }

    private fun isLand(lon: Float, lat: Float): Boolean {
        for (i in polygons.indices) {
            if (polygons[i].contains(lon, lat)) return true
        }
        return false
    }

    fun stepUForLod(lod: Int): Float = LOD_STEPS_U[lod.coerceIn(0, LOD_STEPS_U.lastIndex)]
}
