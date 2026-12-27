package dev.sebastiano.remozio.android.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.Context
import android.content.Intent
import dev.sebastiano.remozio.android.RemozioApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/** The paired Macs on the home screen, and whether a request waits. It never shows a command, and a tap only opens Requests. */
class RequestsWidget : AppWidgetProvider() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == REFRESH) refresh(context) else super.onReceive(context, intent)
    }

    /** Android also calls this after a restart and after an update of the app. */
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) = refresh(context)

    private fun refresh(context: Context) {
        val app = context.applicationContext as? RemozioApplication ?: return
        val result = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try { withTimeoutOrNull(LIMIT_MILLIS) { app.widget.refresh() } } finally { result.finish() }
        }
    }

    internal companion object {
        private const val REFRESH = "dev.sebastiano.remozio.android.REFRESH_WIDGET"
        /** Android allows a receiver about 10 seconds. */
        private const val LIMIT_MILLIS = 8_000L

        fun refreshIntent(context: Context): PendingIntent = PendingIntent.getBroadcast(context, 0,
            Intent(context, RequestsWidget::class.java).setAction(REFRESH), PendingIntent.FLAG_IMMUTABLE)
    }
}
