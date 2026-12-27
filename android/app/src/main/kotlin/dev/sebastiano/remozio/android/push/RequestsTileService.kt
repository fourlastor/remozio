package dev.sebastiano.remozio.android.push

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.requests.CommandNotificationIntents

/**
 * Opens Requests from the Quick Settings panel. It says only what the notifications say, and never names a command
 * or a Mac, because the panel is also on the lock screen.
 */
class RequestsTileService : TileService() {
    private val handler = Handler(Looper.getMainLooper())
    /** The tile only reads. */
    private val notifications by lazy { AndroidWakeNotifications(this) { } }
    private var shown: WaitingAlerts? = null

    /** Runs only while the panel is open. A request can arrive, end or time out in that time. */
    private val refresh = object : Runnable {
        override fun run() {
            show(notifications.waiting())
            handler.postDelayed(this, REFRESH_MILLIS)
        }
    }

    override fun onStartListening() {
        shown = null
        handler.removeCallbacks(refresh)
        refresh.run()
    }

    override fun onStopListening() = handler.removeCallbacks(refresh)

    override fun onDestroy() {
        handler.removeCallbacks(refresh)
        super.onDestroy()
    }

    override fun onClick() = if (isLocked) unlockAndRun(::open) else open()

    private fun open() = startActivityAndCollapse(PendingIntent.getActivity(this, 0,
        CommandNotificationIntents.inbox(this).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))

    private fun show(alerts: WaitingAlerts) {
        val tile = qsTile ?: return
        if (alerts == shown) return
        shown = alerts
        tile.state = if (alerts.requests > 0 || alerts.unnamed) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.subtitle = tileText(this, alerts)
        tile.updateTile()
    }

    private companion object { const val REFRESH_MILLIS = 1_000L }
}

/** Without an alert the tile does not say that nothing waits. The phone cannot know that while the app is closed. */
internal fun tileText(context: Context, alerts: WaitingAlerts): String = when {
    alerts.requests > 0 -> context.resources.getQuantityString(R.plurals.tile_waiting, alerts.requests, alerts.requests)
    alerts.unnamed -> context.getString(R.string.tile_unnamed)
    else -> context.getString(R.string.tile_open)
}
