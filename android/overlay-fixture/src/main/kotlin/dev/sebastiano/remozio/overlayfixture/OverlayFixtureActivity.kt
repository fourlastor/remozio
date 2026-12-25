package dev.sebastiano.remozio.overlayfixture

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

/** Shows and hides [TestOverlay]. The overlay stays when the user leaves this screen, until they hide it or stop the app. */
class OverlayFixtureActivity : Activity() {
    private lateinit var allow: Button
    private lateinit var toggle: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        allow = Button(this).apply {
            setText(R.string.allow)
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.fromParts("package", packageName, null)))
            }
        }
        toggle = Button(this).apply {
            setOnClickListener {
                if (TestOverlay.isShown) TestOverlay.hide() else TestOverlay.show(applicationContext)
                update()
            }
        }
        val space = (24 * resources.displayMetrics.density).toInt()
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            fitsSystemWindows = true
            addView(LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(space, space, space, space)
                addView(TextView(context).apply { setText(R.string.description); textSize = 16f })
                addView(allow)
                addView(toggle)
            })
        })
    }

    override fun onResume() {
        super.onResume()
        // The user can change the permission in Settings and come back.
        if (!Settings.canDrawOverlays(this)) TestOverlay.hide()
        update()
    }

    private fun update() {
        val allowed = Settings.canDrawOverlays(this)
        allow.visibility = if (allowed) View.GONE else View.VISIBLE
        toggle.isEnabled = allowed
        toggle.setText(if (TestOverlay.isShown) R.string.hide else R.string.show)
    }
}
