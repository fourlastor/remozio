package dev.sebastiano.remozio.android.widget

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.icu.text.ListFormatter
import android.util.SizeF
import android.view.View
import android.widget.RemoteViews
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.push.WaitingAlerts
import dev.sebastiano.remozio.android.requests.CommandNotificationIntents
import dev.sebastiano.remozio.android.ui.MacKind
import dev.sebastiano.remozio.android.ui.MacScreen
import dev.sebastiano.remozio.android.ui.macBitmap

internal class WidgetMac(val name: String, val kind: MacKind?, val asks: Boolean)

/** [macs] is null when the phone could not read its pairings. */
internal class WidgetContent(val macs: List<WidgetMac>?, val alerts: WaitingAlerts) {
    val waits = alerts.requests > 0 || alerts.unnamed
}

/** Without an alert it does not say that nothing waits. The phone cannot know that while the app is closed. */
internal fun widgetTitle(context: Context, content: WidgetContent, short: Boolean): String = when {
    content.alerts.requests > 0 -> context.resources.getQuantityString(if (short) R.plurals.tile_waiting else R.plurals.commands_waiting, content.alerts.requests, content.alerts.requests)
    content.alerts.unnamed -> context.getString(R.string.tile_unnamed)
    content.macs?.isEmpty() == true -> context.getString(R.string.no_macs_paired)
    else -> context.getString(R.string.app_name)
}

/** Names the Macs that ask, because their amber drawing alone must not say it. */
internal fun widgetText(context: Context, content: WidgetContent): String {
    val asking = content.macs.orEmpty().filter { it.asks }.map { it.name }
    return when {
        content.waits && asking.isNotEmpty() -> ListFormatter.getInstance().format(asking)
        !content.waits && content.macs?.isEmpty() == true -> context.getString(R.string.pairing_setup_title)
        else -> context.getString(R.string.tile_open)
    }
}

/** Android picks the largest of these that fits. */
internal fun widgetViews(context: Context, content: WidgetContent): RemoteViews {
    // Large text needs the place of the button and of the longer title.
    val large = context.resources.configuration.fontScale > 1.3f
    val sizes = buildMap {
        put(SizeF(110f, 40f), row(context, content, wide = false, text = !large))
        put(SizeF(if (large) 340f else 250f, 40f), row(context, content, wide = true, text = !large))
        if (large) {
            put(SizeF(110f, 90f), row(context, content, wide = false, text = true))
            put(SizeF(340f, 90f), row(context, content, wide = true, text = true))
        }
        if (!content.macs.isNullOrEmpty()) for ((height, drawing) in if (large) listOf(200f to 48f) else listOf(130f to 40f, 160f to 64f)) {
            put(SizeF(180f, height), shelf(context, content, places = 2, wide = false, minOf(drawing, 52f)))
            if (!large) put(SizeF(250f, height), shelf(context, content, places = 3, wide = true, drawing))
            put(SizeF(340f, height), shelf(context, content, places = if (large) 3 else 4, wide = true, drawing))
        }
    }
    return RemoteViews(sizes)
}

private fun row(context: Context, content: WidgetContent, wide: Boolean, text: Boolean) =
    RemoteViews(context.packageName, R.layout.widget_row).apply {
        header(context, content, wide)
        if (!text) setViewVisibility(R.id.widget_text, View.GONE)
        val mac = content.macs?.let { macs -> macs.firstOrNull { it.asks } ?: macs.firstOrNull() }
        // In a narrow place the words need all of it. Pairings that the phone could not read have no drawing.
        if (wide && content.macs != null || mac != null && context.resources.configuration.fontScale <= 1.3f) draw(context, mac, 36f)
        else setViewVisibility(R.id.widget_mac, View.GONE)
    }

private fun shelf(context: Context, content: WidgetContent, places: Int, wide: Boolean, drawing: Float) =
    RemoteViews(context.packageName, R.layout.widget_shelf).apply {
        header(context, content, wide)
        // The Macs that ask come first, so one of them is never behind the number.
        val macs = content.macs.orEmpty().sortedByDescending { it.asks }
        val shown = if (macs.size > places) macs.take(places - 1) else macs
        removeAllViews(R.id.widget_macs)
        shown.forEach { mac ->
            addView(R.id.widget_macs, name(context, content, mac.name).apply { draw(context, mac, drawing) })
        }
        if (shown.size < macs.size) addView(R.id.widget_macs, name(context, content, context.getString(R.string.widget_more_macs, macs.size - shown.size)))
    }

private fun name(context: Context, content: WidgetContent, name: String) = RemoteViews(context.packageName, R.layout.widget_mac).apply {
    setTextViewText(R.id.widget_name, name)
    setColor(R.id.widget_name, "setTextColor", if (content.waits) R.color.widget_title_waiting else R.color.widget_title)
}

private fun RemoteViews.header(context: Context, content: WidgetContent, wide: Boolean) {
    setTextViewText(R.id.widget_title, widgetTitle(context, content, short = !wide || context.resources.configuration.fontScale > 1.3f))
    setTextViewText(R.id.widget_text, widgetText(context, content))
    if (content.waits) {
        setInt(android.R.id.background, "setBackgroundResource", R.drawable.widget_waiting)
        setColor(R.id.widget_title, "setTextColor", R.color.widget_title_waiting)
        setColor(R.id.widget_text, "setTextColor", R.color.widget_text_waiting)
    }
    setViewVisibility(R.id.widget_review, if (content.waits && wide) View.VISIBLE else View.GONE)
    setOnClickPendingIntent(android.R.id.background, PendingIntent.getActivity(context, 0,
        CommandNotificationIntents.inbox(context).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
}

/** The phone does not know here whether a Mac answers, so its screen is on but empty. Without a Mac, the drawing is a plain screen that is off. */
private fun RemoteViews.draw(context: Context, mac: WidgetMac?, height: Float) {
    val pixels = height * context.resources.displayMetrics.density
    val screen = when { mac == null -> MacScreen.OFF; mac.asks -> MacScreen.ASKS; else -> MacScreen.CHECKS }
    fun picture(dark: Boolean) = Icon.createWithBitmap(macBitmap(mac?.kind, screen, dark, pixels))
    setIcon(R.id.widget_mac, "setImageIcon", picture(dark = false), picture(dark = true))
}
