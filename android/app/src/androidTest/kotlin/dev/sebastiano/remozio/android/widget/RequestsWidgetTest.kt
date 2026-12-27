package dev.sebastiano.remozio.android.widget

import android.Manifest
import android.appwidget.AppWidgetHost
import android.appwidget.AppWidgetHostView
import android.appwidget.AppWidgetManager
import android.content.ComponentName
import android.content.Context
import android.content.res.Configuration
import android.os.SystemClock
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.compose.material3.ColorScheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.test.platform.app.InstrumentationRegistry
import dev.remozio.phone.push.WakeNotificationResult
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.RemozioApplication
import dev.sebastiano.remozio.android.push.WaitingAlerts
import dev.sebastiano.remozio.android.requests.CommandNotificationTarget
import dev.sebastiano.remozio.android.requests.CommandNotificationText
import dev.sebastiano.remozio.android.requests.CommandRequestNotice
import dev.sebastiano.remozio.android.ui.DarkColors
import dev.sebastiano.remozio.android.ui.LightColors
import dev.sebastiano.remozio.android.ui.MacKind
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** A real widget host with fabricated Macs and requests. The IDs select no real request. */
class RequestsWidgetTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext.applicationContext as RemozioApplication
    private val manager = AppWidgetManager.getInstance(app)
    private val host = AppWidgetHost(app, 1373)
    private val publisher = app.notificationPublisher
    private val record = id(1)
    private lateinit var view: AppWidgetHostView

    private fun id(value: Int, size: Int = 16) = CborValue.Bytes(ByteArray(size) { value.toByte() })
    private fun target(request: Int) = CommandNotificationTarget(record, id(2), id(3), id(4), id(request), id(request, 32))
    private fun post(request: Int, lifetime: Long = 60_000) = assertEquals(WakeNotificationResult.POSTED, publisher.postRequest(CommandRequestNotice(
        target(request), CommandNotificationText(501u, "root", "Studio", CommandNotificationText.Command.Whole("/usr/bin/id -u"), "/Users/alex"),
        lifetime, true, false, true)))

    @Before fun place() {
        instrumentation.uiAutomation.grantRuntimePermission(app.packageName, Manifest.permission.POST_NOTIFICATIONS)
        publisher.cancelAll()
        val id = host.allocateAppWidgetId()
        instrumentation.uiAutomation.adoptShellPermissionIdentity(Manifest.permission.BIND_APPWIDGET)
        try { assertTrue(manager.bindAppWidgetIdIfAllowed(id, ComponentName(app, RequestsWidget::class.java))) }
        finally { instrumentation.uiAutomation.dropShellPermissionIdentity() }
        instrumentation.runOnMainSync {
            host.startListening()
            view = host.createView(app, id, manager.getAppWidgetInfo(id))
            size(320f, 180f)
        }
    }

    @After fun clear() {
        publisher.cancelRecord(record); publisher.cancelAll()
        instrumentation.runOnMainSync { host.stopListening() }
        host.deleteHost()
    }

    /** The view picks a layout by the size that it has on the screen. */
    private fun size(width: Float, height: Float) {
        val density = app.resources.displayMetrics.density
        fun exactly(value: Float) = View.MeasureSpec.makeMeasureSpec((value * density).toInt(), View.MeasureSpec.EXACTLY)
        view.measure(exactly(width), exactly(height))
        view.layout(0, 0, view.measuredWidth, view.measuredHeight)
    }
    private fun texts(from: View = view): List<String> = when {
        from.visibility != View.VISIBLE -> emptyList()
        from is TextView -> listOf(from.text.toString())
        from is ViewGroup -> (0 until from.childCount).flatMap { texts(from.getChildAt(it)) }
        else -> emptyList()
    }
    private fun shown(content: WidgetContent, width: Float = 320f, height: Float = 180f): List<String> {
        var result = emptyList<String>()
        instrumentation.runOnMainSync { size(width, height); view.updateAppWidget(widgetViews(app, content)); result = texts() }
        return result
    }
    private fun await(vararg expected: String) {
        val end = SystemClock.elapsedRealtime() + 10_000
        var last = emptyList<String>()
        while (SystemClock.elapsedRealtime() < end) {
            instrumentation.runOnMainSync { last = texts() }
            if (last == expected.toList()) return
            SystemClock.sleep(50)
        }
        throw AssertionError("expected ${expected.toList()}, was $last")
    }

    private val none = WaitingAlerts(0, unnamed = false)
    private fun macs(vararg asks: Boolean) = asks.mapIndexed { index, value -> WidgetMac("Mac ${index + 1}", MacKind.entries[index % 5], value) }

    @Test fun itShowsTheMacsAndNeverSaysThatNothingWaits() {
        assertEquals(listOf("Remozio", "Open requests", "Mac 1", "Mac 2"), shown(WidgetContent(macs(false, false), none)))
        assertEquals(listOf("Remozio", "Open requests"), shown(WidgetContent(macs(false, false), none), 200f, 60f))
        assertEquals(listOf("No Macs paired", "Pair a Mac"), shown(WidgetContent(emptyList(), none)))
        // The phone could not read its pairings, so it does not say that there are none.
        assertEquals(listOf("Remozio", "Open requests"), shown(WidgetContent(null, none)))
    }

    @Test fun aWaitingRequestNamesItsMacAndPutsItFirst() {
        val content = WidgetContent(macs(false, false, false, false, true), WaitingAlerts(1, false))
        assertEquals(listOf("1 request is waiting", "Mac 5", "Review", "Mac 5", "Mac 1", "+3"), shown(content))
        assertEquals(listOf("1 request is waiting", "Mac 5", "Review"), shown(content, 320f, 60f))
        assertEquals(listOf("1 waiting", "Mac 5"), shown(content, 200f, 60f))
        assertEquals(listOf("Needs approval", "Mac 1", "Review", "Mac 1"), shown(WidgetContent(macs(true), WaitingAlerts(0, true))))
    }

    @Test fun itFollowsTheAlertsAlsoWhenOneRunsOutOrTheAppRemovesIt() {
        app.widget.changed()
        await("No Macs paired", "Pair a Mac")
        post(7)
        await("1 request is waiting", "Open requests", "Review")
        publisher.cancelRequest(target(7))
        await("No Macs paired", "Pair a Mac")
        // The buttons in Settings remove all alerts at once.
        post(9)
        await("1 request is waiting", "Open requests", "Review")
        assertTrue(publisher.cancelAll())
        await("No Macs paired", "Pair a Mac")
        // Only Android knows when this time is over.
        post(8, lifetime = 2_000)
        await("1 request is waiting", "Open requests", "Review")
        await("No Macs paired", "Pair a Mac")
    }

    @Test fun itStaysOffTheLockScreen() {
        val info = manager.installedProviders.single { it.provider == ComponentName(app, RequestsWidget::class.java) }
        assertEquals(0, info.widgetCategory and android.appwidget.AppWidgetProviderInfo.WIDGET_CATEGORY_KEYGUARD)
        assertFalse(info.widgetCategory and android.appwidget.AppWidgetProviderInfo.WIDGET_CATEGORY_NOT_KEYGUARD == 0)
    }

    @Test fun itsColorsAreThoseOfTheApp() {
        fun check(night: Int, scheme: ColorScheme, rows: Color) {
            val context: Context = app.createConfigurationContext(Configuration(app.resources.configuration).apply {
                uiMode = uiMode and Configuration.UI_MODE_NIGHT_MASK.inv() or night
            })
            mapOf(R.color.widget_surface to rows, R.color.widget_waiting to scheme.tertiaryContainer,
                R.color.widget_title to scheme.onSurface, R.color.widget_text to scheme.onSurfaceVariant,
                R.color.widget_title_waiting to scheme.onTertiaryContainer, R.color.widget_text_waiting to scheme.onTertiaryContainer,
                R.color.widget_line to scheme.outline, R.color.widget_action to scheme.primary, R.color.widget_on_action to scheme.onPrimary,
            ).forEach { (id, color) -> assertEquals(app.resources.getResourceEntryName(id), color.toArgb(), context.getColor(id)) }
        }
        check(Configuration.UI_MODE_NIGHT_NO, LightColors, LightColors.surfaceBright)
        check(Configuration.UI_MODE_NIGHT_YES, DarkColors, DarkColors.surfaceBright)
    }
}
