package app.telepat.data

import app.telepat.R
import java.util.Locale
import kotlin.math.min

data class StatsBar(
    val ts: Long,
    val qualityPct: Int,
    val speedKbps: Long,
    val bytes: Long,
    val rttMs: Int,
    val onlinePct: Int,
    val samples: Int,
)

data class PeerStats(
    val peerId: String,
    val qualityPct: Int = 0,
    val confidencePct: Int = 0,
    val onlinePct: Int = 0,
    val recentSpeedKbps: Long = 0,
    val peakSpeedKbps: Long = 0,
    val totalBytesWindow: Long = 0,
    val totalBytesAll: Long = 0,
    val medianRttMs: Int = 0,
    val lossPct: Int = 0,
    val punchSuccessPct: Int = 0,
    val hardDropsWindow: Int = 0,
    val gracefulDrainsWin: Int = 0,
    val uniqueReporters: Int = 0,
    val thanksCount: Long = 0,
    val bucketSec: Int = 300,
    val bars: List<StatsBar> = emptyList(),
)

data class TrustedPeer(
    val peerId: String,
    val ikPubB64: String,
    val ekPubB64: String,
    val ekValidUntil: Long,
    val ekSigB64: String,
    val name: String,
)

data class FriendInviteToken(
    val token: String,
    val expiresAtSec: Long,
)

data class DailyShareStat(
    val dateIso: String, // YYYY-MM-DD (local date)
    val bytes: Long = 0L,
    val peopleCount: Int = 0,
) {
    val isActive: Boolean get() = bytes > 0L || peopleCount > 0
}

data class ThanksRecord(
    val fromName: String,
    val fromCountry: String,
    val tsSec: Long,
) {
    val flagEmoji: String get() = CountryDirectory.flagFor(fromCountry)
    val countryDisplayName: String get() = CountryDirectory.nameFor(fromCountry)
}

object DailyShareStats {
    private const val MB = 1_048_576L

    /** Maps a day's shared traffic & helped people to a 0..4 heatmap intensity bucket. */
    fun intensityLevel(bytes: Long, peopleCount: Int): Int = when {
        bytes <= 0L && peopleCount <= 0 -> 0
        bytes >= 250L * MB || peopleCount >= 8 -> 4
        bytes >= 50L * MB || peopleCount >= 4 -> 3
        bytes >= 5L * MB || peopleCount >= 2 -> 2
        else -> 1
    }

    /** Counts consecutive active days ending today (or yesterday if today hasn't had activity yet). */
    fun computeStreak(history: Map<String, DailyShareStat>, today: java.time.LocalDate): Int {
        val todayStat = history[today.toString()]
        var cursor = if (todayStat?.isActive == true) today else today.minusDays(1)
        var streak = 0
        while (history[cursor.toString()]?.isActive == true) {
            streak++
            cursor = cursor.minusDays(1)
        }
        return streak
    }

    fun totalPeopleHelped(history: Map<String, DailyShareStat>): Int =
        history.values.sumOf { it.peopleCount.coerceAtLeast(0) }
}

enum class SharingPreset {
    GENTLE,
    BALANCED,
    MAX,
    CUSTOM,
}

fun SeederLimits.detectPreset(): SharingPreset = when {
    dailyVolumeLimitMb == 2_048L && speedLimitMbps == 5 && wifiOnly && !chargingOnly && minBatteryPct == 35 ->
        SharingPreset.GENTLE
    dailyVolumeLimitMb == 0L && speedLimitMbps == SeederLimits.DEFAULT_OPTIMAL_SPEED_MBPS && !wifiOnly && !chargingOnly && minBatteryPct == 25 ->
        SharingPreset.BALANCED
    dailyVolumeLimitMb == 0L && speedLimitMbps == 0 && !wifiOnly && !chargingOnly && minBatteryPct == 15 ->
        SharingPreset.MAX
    else -> SharingPreset.CUSTOM
}

data class PeerNode(
    val peerId: String,
    val name: String,
    val countryCode: String,
    val natType: String,
    val netKind: String,
    val hasIpv6: Boolean,
    val charging: Boolean,
    val exitReady: Boolean,
    val loadPct: Int,
    val activeClients: Int,
    val maxClients: Int,
    val online: Boolean,
    val stats: PeerStats,
    val isPublic: Boolean = false,
    val isSample: Boolean = false,
) {
    /** True only when the peer is online on the Coordinator AND actively accepting exit traffic. */
    val isConnectable: Boolean get() = online && exitReady
    val qualityPct: Int get() = stats.qualityPct
    val thanksCount: Long get() = stats.thanksCount
    val seederRank: SeederRank get() = SeederRank.forStats(stats.totalBytesAll, stats.thanksCount).first
    val flagEmoji: String get() = CountryDirectory.flagFor(countryCode)
    val countryDisplayName: String get() = CountryDirectory.nameFor(countryCode)
    val isNatDirectCompatible: Boolean
        get() = hasIpv6 || natType in setOf("ipv6_direct", "open", "eim_cone", "edm_seq")
}

/**
 * Seeder sharing policies.
 * Defaults per product design:
 *  - Unlimited daily volume (0 MB = unlimited)
 *  - Optimal 15 Mbps speed cap so mobile radio + CPU stay cool without melting the phone
 *  - Wi-Fi only disabled by default so seeding works on both Wi-Fi and cellular
 *  - Seeding over another VPN allowed by default (opt-in pause for strict separation)
 *  - Auto-DRAIN at 25% battery
 */
data class SeederLimits(
    val dailyVolumeLimitMb: Long = 0L, // 0 = Unlimited (default!)
    val speedLimitMbps: Int = DEFAULT_OPTIMAL_SPEED_MBPS, // 0 = Unlimited, 15 = optimal default
    val wifiOnly: Boolean = false,
    val chargingOnly: Boolean = false,
    val pauseOnForeignVpn: Boolean = false,
    val minBatteryPct: Int = 25,
    val maxClients: Int = 3,
    val publicExit: Boolean = false, // Opt-in Open Sharing on the global map
) {
    val isVolumeUnlimited: Boolean get() = dailyVolumeLimitMb <= 0L
    val isSpeedUnlimited: Boolean get() = speedLimitMbps <= 0

    companion object {
        const val DEFAULT_OPTIMAL_SPEED_MBPS = 15
    }
}

data class SeedEnvironment(
    val isWifiConnected: Boolean,
    val isCharging: Boolean,
    val batteryPct: Int,
    val hasForeignVpn: Boolean,
    val isOwnVpnActive: Boolean,
    val sessionSeededBytes: Long,
)

object SeedPolicy {
    const val PAUSE_FOREIGN_VPN = "foreign_vpn"
    const val PAUSE_WIFI_ONLY = "wifi_only"
    const val PAUSE_CHARGING_ONLY = "charging_only"
    const val PAUSE_LOW_BATTERY = "low_battery"
    const val PAUSE_VOLUME_LIMIT = "volume_limit"

    fun evaluatePauseReason(limits: SeederLimits, env: SeedEnvironment): String? {
        if (limits.pauseOnForeignVpn && env.hasForeignVpn && !env.isOwnVpnActive) {
            return PAUSE_FOREIGN_VPN
        }
        if (limits.wifiOnly && !env.isWifiConnected) {
            return PAUSE_WIFI_ONLY
        }
        if (limits.chargingOnly && !env.isCharging) {
            return PAUSE_CHARGING_ONLY
        }
        if (env.batteryPct < limits.minBatteryPct && !env.isCharging) {
            return PAUSE_LOW_BATTERY
        }
        if (!limits.isVolumeUnlimited) {
            val limitBytes = limits.dailyVolumeLimitMb * 1_048_576L
            if (env.sessionSeededBytes >= limitBytes) {
                return PAUSE_VOLUME_LIMIT
            }
        }
        return null
    }

    fun drainCodeForPause(reason: String?): Int = when (reason) {
        PAUSE_LOW_BATTERY -> 0x11
        PAUSE_WIFI_ONLY, PAUSE_CHARGING_ONLY, PAUSE_VOLUME_LIMIT -> 0x12
        PAUSE_FOREIGN_VPN -> 0x13
        else -> 0x10
    }
}

enum class VpnStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    FAILOVER,
}

data class ClientConnectionState(
    val status: VpnStatus = VpnStatus.DISCONNECTED,
    val activePeer: PeerNode? = null,
    val standbyPeerName: String? = null,
    val transportLabel: String = "Direct P2P QUIC",
    val sessionRxBytes: Long = 0L,
    val sessionTxBytes: Long = 0L,
    val rxSpeedBps: Long = 0L,
    val txSpeedBps: Long = 0L,
    val connectedSinceMs: Long = 0L,
    val lastThankedPeerId: String? = null,
    val lastThankedAtMs: Long = 0L,
) {
    val sessionTotalBytes: Long get() = sessionRxBytes + sessionTxBytes
}

data class ConnectedClientInfo(
    val peerId: String,
    val displayName: String,
    val countryCode: String,
    val isPublic: Boolean,
    val connectedAtSec: Long,
    val bytes: Long,
) {
    val flagEmoji: String get() = CountryDirectory.flagFor(countryCode)
    val countryDisplayName: String get() = CountryDirectory.nameFor(countryCode)
}

data class SeedState(
    val enabled: Boolean = false,
    val active: Boolean = false,
    val pauseReason: String? = null, // See SeedPolicy.PAUSE_*
    val overForeignVpn: Boolean = false,
    val batteryPct: Int = 100,
    val connectedFriends: Int = 0,
    val connectedClients: List<ConnectedClientInfo> = emptyList(),
    val sessionSeededBytes: Long = 0L,
    val lifetimeSeededBytes: Long = 0L,
    val currentSpeedBps: Long = 0L,
    val rxSpeedBps: Long = 0L,
    val txSpeedBps: Long = 0L,
    val thanksCount: Long = 0L,
    val recentThankDelta: Long = 0L,
    val bars: List<StatsBar> = emptyList(),
)

enum class SeederRank(
    val titleRes: Int,
    val minScorePoints: Long,
    val nextScorePoints: Long?,
) {
    SPARK(R.string.rank_spark, 0L, 500L),
    BRIDGE(R.string.rank_bridge, 500L, 2_500L),
    BEACON(R.string.rank_beacon, 2_500L, 10_000L),
    PORTAL(R.string.rank_portal, 10_000L, 35_000L),
    GUARDIAN(R.string.rank_guardian, 35_000L, null);

    companion object {
        /**
         * Casual gamification score: 1 point per MB seeded + 25 points per friend's "Thank you".
         */
        fun computePoints(lifetimeSeededBytes: Long, thanksCount: Long): Long {
            val mbPoints = (lifetimeSeededBytes / 1_048_576L).coerceAtLeast(0L)
            val thankPoints = thanksCount.coerceAtLeast(0L) * 25L
            return mbPoints + thankPoints
        }

        fun forStats(lifetimeSeededBytes: Long, thanksCount: Long): Pair<SeederRank, Int> {
            val pts = computePoints(lifetimeSeededBytes, thanksCount)
            val rank = entries.lastOrNull { pts >= it.minScorePoints } ?: SPARK
            val next = rank.nextScorePoints ?: return rank to 100
            val span = (next - rank.minScorePoints).coerceAtLeast(1L)
            val progress = (((pts - rank.minScorePoints) * 100L) / span).toInt()
            return rank to min(100, progress.coerceAtLeast(0))
        }
    }
}

data class CountryGeo(
    val code: String,
    val nameRu: String,
    val nameEn: String,
    val lat: Float,
    val lon: Float,
) {
    /** Normalized map coordinates [0..1] matching WorldLandData equirectangular projection. */
    val normX: Float get() = ((lon + 180f) / 360f).coerceIn(0f, 1f)
    val normY: Float get() = ((78f - lat) / 136f).coerceIn(0f, 1f)
}

object CountryDirectory {
    private val countries = listOf(
        // Western & Northern Europe
        CountryGeo("DE", "Германия", "Germany", 51.16f, 10.45f),
        CountryGeo("NL", "Нидерланды", "Netherlands", 52.13f, 5.29f),
        CountryGeo("BE", "Бельгия", "Belgium", 50.85f, 4.35f),
        CountryGeo("LU", "Люксембург", "Luxembourg", 49.61f, 6.13f),
        CountryGeo("FR", "Франция", "France", 46.60f, 2.21f),
        CountryGeo("GB", "Великобритания", "United Kingdom", 53.50f, -2.20f),
        CountryGeo("IE", "Ирландия", "Ireland", 53.35f, -7.80f),
        CountryGeo("ES", "Испания", "Spain", 40.42f, -3.70f),
        CountryGeo("PT", "Португалия", "Portugal", 39.40f, -8.22f),
        CountryGeo("IT", "Италия", "Italy", 42.83f, 12.83f),
        CountryGeo("CH", "Швейцария", "Switzerland", 46.82f, 8.23f),
        CountryGeo("AT", "Австрия", "Austria", 47.52f, 14.55f),
        CountryGeo("DK", "Дания", "Denmark", 56.00f, 9.50f),
        CountryGeo("NO", "Норвегия", "Norway", 61.50f, 8.50f),
        CountryGeo("SE", "Швеция", "Sweden", 61.00f, 15.50f),
        CountryGeo("FI", "Финляндия", "Finland", 62.50f, 25.75f),
        CountryGeo("IS", "Исландия", "Iceland", 64.96f, -19.02f),
        // Central & Eastern Europe
        CountryGeo("PL", "Польша", "Poland", 52.00f, 19.14f),
        CountryGeo("CZ", "Чехия", "Czechia", 49.82f, 15.47f),
        CountryGeo("SK", "Словакия", "Slovakia", 48.67f, 19.70f),
        CountryGeo("HU", "Венгрия", "Hungary", 47.16f, 19.50f),
        CountryGeo("RO", "Румыния", "Romania", 45.94f, 24.97f),
        CountryGeo("BG", "Болгария", "Bulgaria", 42.73f, 25.49f),
        CountryGeo("GR", "Греция", "Greece", 39.07f, 21.82f),
        CountryGeo("CY", "Кипр", "Cyprus", 35.13f, 33.43f),
        CountryGeo("HR", "Хорватия", "Croatia", 45.10f, 15.20f),
        CountryGeo("SI", "Словения", "Slovenia", 46.15f, 14.99f),
        CountryGeo("RS", "Сербия", "Serbia", 44.02f, 21.01f),
        CountryGeo("ME", "Черногория", "Montenegro", 42.71f, 19.37f),
        CountryGeo("EE", "Эстония", "Estonia", 58.60f, 25.01f),
        CountryGeo("LV", "Латвия", "Latvia", 56.88f, 24.60f),
        CountryGeo("LT", "Литва", "Lithuania", 55.17f, 23.88f),
        CountryGeo("UA", "Украина", "Ukraine", 49.00f, 31.17f),
        CountryGeo("BY", "Беларусь", "Belarus", 53.71f, 27.95f),
        CountryGeo("MD", "Молдова", "Moldova", 47.41f, 28.37f),
        CountryGeo("RU", "Россия", "Russia", 55.75f, 37.62f),
        // Caucasus, Middle East, Central Asia
        CountryGeo("TR", "Турция", "Turkey", 39.00f, 35.24f),
        CountryGeo("GE", "Грузия", "Georgia", 42.32f, 43.36f),
        CountryGeo("AM", "Армения", "Armenia", 40.07f, 45.04f),
        CountryGeo("AZ", "Азербайджан", "Azerbaijan", 40.14f, 47.58f),
        CountryGeo("KZ", "Казахстан", "Kazakhstan", 48.02f, 66.92f),
        CountryGeo("UZ", "Узбекистан", "Uzbekistan", 41.38f, 64.59f),
        CountryGeo("IL", "Израиль", "Israel", 31.50f, 34.85f),
        CountryGeo("AE", "ОАЭ", "UAE", 24.45f, 54.38f),
        CountryGeo("SA", "Саудовская Аравия", "Saudi Arabia", 24.71f, 46.68f),
        CountryGeo("QA", "Катар", "Qatar", 25.35f, 51.18f),
        // Asia-Pacific
        CountryGeo("IN", "Индия", "India", 21.15f, 79.09f),
        CountryGeo("TH", "Таиланд", "Thailand", 15.87f, 100.99f),
        CountryGeo("VN", "Вьетнам", "Vietnam", 15.90f, 107.80f),
        CountryGeo("MY", "Малайзия", "Malaysia", 4.21f, 101.98f),
        CountryGeo("SG", "Сингапур", "Singapore", 1.35f, 103.82f),
        CountryGeo("ID", "Индонезия", "Indonesia", -6.20f, 106.85f),
        CountryGeo("PH", "Филиппины", "Philippines", 12.88f, 121.77f),
        CountryGeo("HK", "Гонконг", "Hong Kong", 22.32f, 114.17f),
        CountryGeo("TW", "Тайвань", "Taiwan", 23.70f, 121.00f),
        CountryGeo("CN", "Китай", "China", 35.86f, 104.20f),
        CountryGeo("KR", "Южная Корея", "South Korea", 36.50f, 127.80f),
        CountryGeo("JP", "Япония", "Japan", 36.20f, 138.25f),
        CountryGeo("AU", "Австралия", "Australia", -25.27f, 133.78f),
        CountryGeo("NZ", "Новая Зеландия", "New Zealand", -41.29f, 174.78f),
        // Americas
        CountryGeo("US", "США", "United States", 39.50f, -98.35f),
        CountryGeo("CA", "Канада", "Canada", 56.13f, -106.35f),
        CountryGeo("MX", "Мексика", "Mexico", 23.63f, -102.55f),
        CountryGeo("BR", "Бразилия", "Brazil", -14.24f, -51.93f),
        CountryGeo("AR", "Аргентина", "Argentina", -34.60f, -58.38f),
        CountryGeo("CL", "Чили", "Chile", -33.45f, -70.67f),
        CountryGeo("CO", "Колумбия", "Colombia", 4.57f, -74.30f),
        CountryGeo("PE", "Перу", "Peru", -9.19f, -75.02f),
        // Africa
        CountryGeo("EG", "Египет", "Egypt", 26.82f, 30.80f),
        CountryGeo("MA", "Марокко", "Morocco", 31.79f, -7.09f),
        CountryGeo("ZA", "ЮАР", "South Africa", -30.56f, 22.94f),
        CountryGeo("KE", "Кения", "Kenya", -1.29f, 36.82f),
        CountryGeo("NG", "Нигерия", "Nigeria", 9.08f, 8.68f),
        CountryGeo("ZZ", "Локальная сеть", "Local Network", 48.00f, 14.00f),
    ).associateBy { it.code }

    fun geoFor(code: String): CountryGeo = countries[code.uppercase()] ?: countries.getValue("ZZ")

    fun nameFor(code: String): String {
        val geo = geoFor(code)
        return if (Locale.getDefault().language.equals("ru", ignoreCase = true)) geo.nameRu else geo.nameEn
    }

    fun flagFor(code: String): String {
        val c = code.uppercase()
        if (c.length != 2 || c == "ZZ" || !c.all { it in 'A'..'Z' }) return "🌐"
        val first = Character.codePointAt(c, 0) - 'A'.code + 0x1F1E6
        val second = Character.codePointAt(c, 1) - 'A'.code + 0x1F1E6
        return String(Character.toChars(first)) + String(Character.toChars(second))
    }
}
