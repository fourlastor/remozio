package dev.sebastiano.remozio.overlayfixture

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Color
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.view.Display
import android.view.Gravity
import android.view.WindowManager
import android.view.WindowManager.LayoutParams
import android.widget.TextView

/** One band across the middle of the screen. Android keeps the process while the band is on the screen, so it needs no service. */
@SuppressLint("StaticFieldLeak") // The view uses a window context of the application, not of the activity.
internal object TestOverlay {
    private var view: TextView? = null
    val isShown: Boolean get() = view != null

    fun show(application: Context) {
        if (view != null) return
        val display = application.getSystemService(DisplayManager::class.java).getDisplay(Display.DEFAULT_DISPLAY)
        val context = application.createWindowContext(display, LayoutParams.TYPE_APPLICATION_OVERLAY, null)
        val band = TextView(context).apply {
            setText(R.string.overlay)
            textSize = 24f
            gravity = Gravity.CENTER
            setTextColor(Color.BLACK)
            setBackgroundColor(Color.YELLOW)
            val space = (24 * resources.displayMetrics.density).toInt()
            setPadding(space, space, space, space)
        }
        context.getSystemService(WindowManager::class.java).addView(band, LayoutParams(
            LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT, LayoutParams.TYPE_APPLICATION_OVERLAY,
            LayoutParams.FLAG_NOT_FOCUSABLE or LayoutParams.FLAG_NOT_TOUCHABLE, PixelFormat.TRANSLUCENT).apply {
            gravity = Gravity.CENTER
            title = "Remozio overlay test"
            // Android blocks touches that pass through an overlay with a higher opacity.
            alpha = 0.8f
        })
        view = band
    }

    fun hide() {
        val shown = view ?: return
        shown.context.getSystemService(WindowManager::class.java).removeViewImmediate(shown)
        view = null
    }
}
