package app.telepat.ui.view

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.util.AttributeSet
import android.util.TypedValue
import android.view.MotionEvent
import android.view.View
import androidx.core.content.ContextCompat
import app.telepat.R
import app.telepat.data.DailyShareStat
import app.telepat.data.DailyShareStats
import app.telepat.ui.Haptics
import com.google.android.material.color.MaterialColors
import java.time.DayOfWeek
import java.time.LocalDate
import java.time.format.TextStyle
import java.time.temporal.TemporalAdjusters
import java.util.Locale

/**
 * GitHub-style daily contribution heatmap in Material 3 Expressive style.
 * Displays the last 12 weeks (Mon–Sun rows × 12 columns), color-coded by daily sharing volume
 * and people helped. Tapping any square selects it with crisp haptic feedback.
 */
class DailyHeatmapView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : View(context, attrs) {

    companion object {
        const val WEEKS = 12
        const val DAYS_IN_WEEK = 7
    }

    var onDaySelected: ((LocalDate, DailyShareStat?) -> Unit)? = null

    private var history: Map<String, DailyShareStat> = emptyMap()
    private var today: LocalDate = LocalDate.now()
    private var startDate: LocalDate = computeStartDate(today)
    private var selectedDate: LocalDate = today

    private val density = resources.displayMetrics.density
    private val cellRect = RectF()
    private val cellPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 2f * density
    }
    private val todayRingPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 1.4f * density
    }
    private val labelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 10f, resources.displayMetrics)
    }

    private val colorEmpty = MaterialColors.getColor(
        this,
        com.google.android.material.R.attr.colorSurfaceContainerHighest,
        0xFFE0E2E8.toInt(),
    )
    private val colorPrimary = MaterialColors.getColor(
        this,
        androidx.appcompat.R.attr.colorPrimary,
        0xFF0061A4.toInt(),
    )
    private val colorOnSurface = MaterialColors.getColor(
        this,
        com.google.android.material.R.attr.colorOnSurface,
        0xFF191C20.toInt(),
    )
    private val colorLabel = MaterialColors.getColor(
        this,
        com.google.android.material.R.attr.colorOnSurfaceVariant,
        0xFF43474E.toInt(),
    )

    // 5-level vibrant emerald ramp (GitHub-style, tuned for both Light and Dark themes).
    private val levelColors = intArrayOf(
        colorEmpty,
        ContextCompat.getColor(context, R.color.heatmap_l1),
        ContextCompat.getColor(context, R.color.heatmap_l2),
        ContextCompat.getColor(context, R.color.heatmap_l3),
        ContextCompat.getColor(context, R.color.heatmap_l4),
    )

    private val labelLess = context.getString(R.string.heatmap_less)
    private val labelMore = context.getString(R.string.heatmap_more)

    private var gridLeft = 0f
    private var gridTop = 0f
    private var cellSize = 0f
    private var cellGap = 0f
    private var downX = 0f
    private var downY = 0f
    private val touchSlop = android.view.ViewConfiguration.get(context).scaledTouchSlop.toFloat()

    init {
        isClickable = true
        labelPaint.color = colorLabel
        strokePaint.color = colorOnSurface
        todayRingPaint.color = colorPrimary
    }

    private fun computeStartDate(anchorToday: LocalDate): LocalDate {
        val currentWeekMonday = anchorToday.with(TemporalAdjusters.previousOrSame(DayOfWeek.MONDAY))
        return currentWeekMonday.minusWeeks((WEEKS - 1).toLong())
    }

    fun setData(
        dailyHistory: Map<String, DailyShareStat>,
        anchorToday: LocalDate = LocalDate.now(),
    ) {
        this.history = dailyHistory
        if (this.today != anchorToday) {
            this.today = anchorToday
            this.startDate = computeStartDate(anchorToday)
            if (selectedDate.isBefore(startDate) || selectedDate.isAfter(today)) {
                selectedDate = today
            }
        }
        invalidate()
        onDaySelected?.invoke(selectedDate, history[selectedDate.toString()])
    }

    fun getSelectedDate(): LocalDate = selectedDate

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val width = MeasureSpec.getSize(widthMeasureSpec)
        val leftLabelW = 26f * density
        val topHeaderH = 18f * density
        val gap = 4f * density
        val availW = (width - paddingLeft - paddingRight - leftLabelW).coerceAtLeast(1f)
        val cs = ((availW - gap * (WEEKS - 1)) / WEEKS).coerceIn(10f * density, 22f * density)
        val desiredH = (paddingTop + paddingBottom + topHeaderH + cs * DAYS_IN_WEEK + gap * (DAYS_IN_WEEK - 1) + 24f * density).toInt()
        setMeasuredDimension(width, resolveSize(desiredH, heightMeasureSpec))
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val leftLabelW = 26f * density
        val topHeaderH = 18f * density
        cellGap = 4f * density

        val availW = (width - paddingLeft - paddingRight - leftLabelW).coerceAtLeast(1f)
        cellSize = ((availW - cellGap * (WEEKS - 1)) / WEEKS).coerceIn(10f * density, 22f * density)
        val totalGridW = cellSize * WEEKS + cellGap * (WEEKS - 1)
        gridLeft = paddingLeft + leftLabelW + ((availW - totalGridW).coerceAtLeast(0f)) / 2f
        gridTop = paddingTop + topHeaderH

        val locale = Locale.getDefault()
        val corner = (cellSize * 0.28f).coerceIn(3f * density, 6f * density)

        // 1. Month labels above columns where a new month begins.
        var lastMonth = -1
        var lastLabelEndX = -100f
        for (col in 0 until WEEKS) {
            val colMonday = startDate.plusWeeks(col.toLong())
            val monthVal = colMonday.monthValue
            if (monthVal != lastMonth) {
                val x = gridLeft + col * (cellSize + cellGap)
                if (x >= lastLabelEndX + 4f * density) {
                    val label = colMonday.month.getDisplayName(TextStyle.SHORT, locale)
                        .replace(".", "")
                        .replaceFirstChar { it.titlecase(locale) }
                    canvas.drawText(label, x, paddingTop + 12f * density, labelPaint)
                    lastLabelEndX = x + labelPaint.measureText(label)
                }
                lastMonth = monthVal
            }
        }

        // 2. Weekday labels (Mon, Wed, Fri) on the left.
        val fm = labelPaint.fontMetrics
        val labelRows = listOf(
            0 to DayOfWeek.MONDAY,
            2 to DayOfWeek.WEDNESDAY,
            4 to DayOfWeek.FRIDAY,
        )
        for ((rowIdx, dow) in labelRows) {
            val shortName = dow.getDisplayName(TextStyle.SHORT, locale)
                .replace(".", "")
                .take(2)
                .replaceFirstChar { it.titlecase(locale) }
            val cy = gridTop + rowIdx * (cellSize + cellGap) + cellSize / 2f
            val ty = cy - (fm.ascent + fm.descent) / 2f
            canvas.drawText(shortName, paddingLeft.toFloat(), ty, labelPaint)
        }

        // 3. Contribution squares.
        for (col in 0 until WEEKS) {
            for (row in 0 until DAYS_IN_WEEK) {
                val date = startDate.plusDays((col * DAYS_IN_WEEK + row).toLong())
                if (date.isAfter(today)) continue

                val left = gridLeft + col * (cellSize + cellGap)
                val top = gridTop + row * (cellSize + cellGap)
                cellRect.set(left, top, left + cellSize, top + cellSize)

                val stat = history[date.toString()]
                val level = if (stat != null) {
                    DailyShareStats.intensityLevel(stat.bytes, stat.peopleCount)
                } else {
                    0
                }
                cellPaint.color = levelColors[level]
                canvas.drawRoundRect(cellRect, corner, corner, cellPaint)

                if (date == selectedDate) {
                    val inset = 1f * density
                    cellRect.inset(-inset, -inset)
                    canvas.drawRoundRect(cellRect, corner + inset, corner + inset, strokePaint)
                } else if (date == today) {
                    val inset = 0.7f * density
                    cellRect.inset(inset, inset)
                    canvas.drawRoundRect(cellRect, corner, corner, todayRingPaint)
                }
            }
        }

        // 4. Compact color intensity legend at bottom-right ("Less ■■■■■ More").
        val legendY = gridTop + DAYS_IN_WEEK * (cellSize + cellGap) + 6f * density
        val legSize = 10f * density
        val legGap = 3.5f * density
        val legCorner = 3f * density
        val moreW = labelPaint.measureText(labelMore)
        val lessW = labelPaint.measureText(labelLess)
        val rightEdge = gridLeft + totalGridW

        var cursorX = rightEdge - moreW
        val textBaseY = legendY + legSize / 2f - (fm.ascent + fm.descent) / 2f
        canvas.drawText(labelMore, cursorX, textBaseY, labelPaint)

        cursorX -= 6f * density
        for (lvl in 4 downTo 0) {
            cursorX -= legSize
            cellRect.set(cursorX, legendY, cursorX + legSize, legendY + legSize)
            cellPaint.color = levelColors[lvl]
            canvas.drawRoundRect(cellRect, legCorner, legCorner, cellPaint)
            if (lvl > 0) cursorX -= legGap
        }
        cursorX -= 6f * density + lessW
        canvas.drawText(labelLess, cursorX, textBaseY, labelPaint)
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                downX = event.x
                downY = event.y
                return true
            }
            MotionEvent.ACTION_UP -> {
                val moved = kotlin.math.hypot((event.x - downX).toDouble(), (event.y - downY).toDouble()).toFloat()
                if (moved <= touchSlop && cellSize > 0f) {
                    val step = cellSize + cellGap
                    val col = ((event.x - gridLeft) / step).toInt()
                    val row = ((event.y - gridTop) / step).toInt()
                    if (col in 0 until WEEKS && row in 0 until DAYS_IN_WEEK) {
                        val date = startDate.plusDays((col * DAYS_IN_WEEK + row).toLong())
                        if (!date.isAfter(today)) {
                            if (date != selectedDate) {
                                selectedDate = date
                                Haptics.tick(this)
                                invalidate()
                                onDaySelected?.invoke(date, history[date.toString()])
                            } else {
                                Haptics.tick(this)
                            }
                        }
                        performClick()
                        return true
                    }
                }
            }
        }
        return super.onTouchEvent(event)
    }

    override fun performClick(): Boolean = super.performClick()
}
