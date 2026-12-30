package app.telepat.data

import org.junit.Assert.assertEquals
import org.junit.Test
import java.time.LocalDate

class DailyShareStatsTest {

    @Test
    fun intensityLevelsScaleWithBytesAndPeople() {
        assertEquals(0, DailyShareStats.intensityLevel(0L, 0))
        assertEquals(1, DailyShareStats.intensityLevel(100_000L, 0))
        assertEquals(1, DailyShareStats.intensityLevel(0L, 1))
        assertEquals(2, DailyShareStats.intensityLevel(10L * 1_048_576L, 1))
        assertEquals(2, DailyShareStats.intensityLevel(0L, 2))
        assertEquals(3, DailyShareStats.intensityLevel(80L * 1_048_576L, 1))
        assertEquals(3, DailyShareStats.intensityLevel(0L, 4))
        assertEquals(4, DailyShareStats.intensityLevel(300L * 1_048_576L, 1))
        assertEquals(4, DailyShareStats.intensityLevel(0L, 8))
    }

    @Test
    fun streakCountsConsecutiveActiveDaysWithGraceForToday() {
        val today = LocalDate.of(2026, 12, 30)
        assertEquals(0, DailyShareStats.computeStreak(emptyMap(), today))

        // Active yesterday and the day before, not yet today -> streak still 2!
        val graceHistory = mapOf(
            "2026-12-29" to DailyShareStat("2026-12-29", bytes = 1_000L, peopleCount = 1),
            "2026-12-28" to DailyShareStat("2026-12-28", bytes = 5_000L, peopleCount = 2),
            "2026-12-26" to DailyShareStat("2026-12-26", bytes = 9_000L, peopleCount = 1),
        )
        assertEquals(2, DailyShareStats.computeStreak(graceHistory, today))
        assertEquals(4, DailyShareStats.totalPeopleHelped(graceHistory))

        // Active today extends streak to 3.
        val withToday = graceHistory + ("2026-12-30" to DailyShareStat("2026-12-30", bytes = 512L, peopleCount = 1))
        assertEquals(3, DailyShareStats.computeStreak(withToday, today))
    }
}
