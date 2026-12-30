package app.telepat

import android.app.Application
import app.telepat.data.TelepatPrefs
import app.telepat.service.TelepatEngine
import com.google.android.material.color.DynamicColors

class TelepatApplication : Application() {
    lateinit var prefs: TelepatPrefs
        private set
    lateinit var engine: TelepatEngine
        private set

    override fun onCreate() {
        super.onCreate()
        // Pure Pixel Experience Material You Dynamic Colors across all activities.
        DynamicColors.applyToActivitiesIfAvailable(this)

        prefs = TelepatPrefs(this)
        engine = TelepatEngine(this, prefs)
        engine.initialize()
    }
}
