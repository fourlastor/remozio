package dev.sebastiano.remozio.android.widget

import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProviderInfo
import android.content.ComponentName
import android.content.Context
import dev.sebastiano.remozio.android.enrollment.MacInventoryState
import dev.sebastiano.remozio.android.push.AndroidWakeNotifications
import dev.sebastiano.remozio.android.push.WaitingAlerts
import dev.sebastiano.remozio.android.routing.MacModels
import dev.sebastiano.remozio.android.ui.MacKind
import dev.sebastiano.remozio.android.ui.macKind
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Draws the widget again when an alert, a pairing or a model changes. Without a widget on the home screen it does nothing. */
internal class RequestsWidgetUpdates(
    private val context: Context,
    private val macs: suspend () -> MacInventoryState,
    private val models: StateFlow<Map<String, String>>,
    private val notifications: AndroidWakeNotifications,
) {
    private val manager = AppWidgetManager.getInstance(context)
    private val provider = ComponentName(context, RequestsWidget::class.java)
    private val changes = Channel<Unit>(Channel.CONFLATED)
    private val drawing = Mutex()

    fun changed() { changes.trySend(Unit) }

    suspend fun run(): Unit = coroutineScope {
        launch { models.collect { changed() } }
        preview()
        for (change in changes) {
            delay(SETTLE_MILLIS)
            refresh()
        }
    }

    suspend fun refresh() = drawing.withLock {
        try {
            if (manager.getAppWidgetIds(provider).isEmpty()) return@withLock
            // An incomplete pairing cannot send a request.
            val paired = (macs() as? MacInventoryState.Ready)?.macs?.filterNot { it.setupIncomplete }
            val asking = notifications.waitingRecords(paired.orEmpty().map { it.recordID })
            val content = WidgetContent(paired?.map {
                WidgetMac(it.label, macKind(models.value[MacModels.key(it.recordID)]), it.recordID in asking)
            }, notifications.waiting())
            manager.updateAppWidget(provider, widgetViews(context, content))
        } catch (_: RuntimeException) {
            // The next change draws it.
        }
    }

    /** The picture in the list of widgets. Android accepts about two of them in an hour, so each installed version sends one. */
    private fun preview() {
        try {
            val preferences = context.getSharedPreferences("widget-v1", Context.MODE_PRIVATE)
            val installed = context.packageManager.getPackageInfo(context.packageName, 0).lastUpdateTime
            if (preferences.getLong(PREVIEW, 0) == installed) return
            val content = WidgetContent(listOf(WidgetMac("MacBook Pro", MacKind.LAPTOP, false), WidgetMac("Mac Studio", MacKind.STUDIO, false)),
                WaitingAlerts(0, unnamed = false))
            if (manager.setWidgetPreview(provider, AppWidgetProviderInfo.WIDGET_CATEGORY_HOME_SCREEN, widgetViews(context, content))) {
                preferences.edit().putLong(PREVIEW, installed).apply()
            }
        } catch (_: RuntimeException) {
            // The list shows the first layout instead.
        }
    }

    private companion object {
        /** Android lists a posted or removed notification a moment later. This also joins changes that come together. */
        const val SETTLE_MILLIS = 300L
        const val PREVIEW = "preview"
    }
}
