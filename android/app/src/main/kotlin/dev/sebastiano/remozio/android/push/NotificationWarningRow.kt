package dev.sebastiano.remozio.android.push

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import dev.sebastiano.remozio.android.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import dev.sebastiano.remozio.android.ui.TextButton

/** What the request warning offers. Every value except NONE means requests cannot appear as notifications. */
internal enum class NotificationWarning { NONE, PERMISSION, APP_SETTINGS, CHANNEL_SETTINGS }

internal fun notificationWarning(access: NotificationAccess?): NotificationWarning = when (access) {
    NotificationAccess.PERMISSION_REQUIRED -> NotificationWarning.PERMISSION
    NotificationAccess.APP_DISABLED -> NotificationWarning.APP_SETTINGS
    NotificationAccess.CHANNEL_DISABLED -> NotificationWarning.CHANNEL_SETTINGS
    else -> NotificationWarning.NONE
}

/**
 * After a denied request, Android shows no dialog once the user has refused twice; the result arrives at once and no
 * rationale is offered. Only then the app notification settings are the way forward.
 */
internal fun notificationPermissionNeedsSettings(granted: Boolean, showsRationale: Boolean): Boolean = !granted && !showsRationale

private tailrec fun Context.activity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.activity()
    else -> null
}

/** Reads notification access on every resume, so the row disappears as soon as notifications are allowed. */
@Composable
internal fun rememberNotificationAccess(refresh: Int = 0): NotificationAccess? {
    val context = LocalContext.current
    val backend = remember(context.applicationContext) { AndroidNotificationSetup(context) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var access by remember { mutableStateOf<NotificationAccess?>(null) }
    LaunchedEffect(backend, lifecycle, refresh) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            access = withContext(Dispatchers.IO) { backend.prepare(); backend.read() }
        }
    }
    return access
}

/**
 * Asks for the runtime permission. When Android will not show the dialog, [openSettingsWhenBlocked] opens the app
 * notification settings instead; automatic requests pass false so that no settings page opens without a tap.
 */
@Composable
internal fun rememberNotificationPermissionRequest(openSettingsWhenBlocked: Boolean = true, onResult: () -> Unit): () -> Unit {
    val context = LocalContext.current
    val backend = remember(context.applicationContext) { AndroidNotificationSetup(context) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        val rationale = context.activity()?.shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS) == true
        if (openSettingsWhenBlocked && notificationPermissionNeedsSettings(granted, rationale)) {
            try { context.startActivity(backend.settingsIntent(channel = false)) } catch (_: RuntimeException) { }
        }
        onResult()
    }
    return {
        try { launcher.launch(Manifest.permission.POST_NOTIFICATIONS) }
        catch (_: RuntimeException) {
            if (openSettingsWhenBlocked) {
                try { context.startActivity(backend.settingsIntent(channel = false)) } catch (_: RuntimeException) { }
            }
        }
    }
}

/** One row on the Requests screen while requests cannot appear as notifications. */
@Composable
internal fun NotificationWarningRow(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val backend = remember(context.applicationContext) { AndroidNotificationSetup(context) }
    var refresh by remember { mutableIntStateOf(0) }
    val warning = notificationWarning(rememberNotificationAccess(refresh))
    val request = rememberNotificationPermissionRequest { refresh++ }
    if (warning == NotificationWarning.NONE) return
    Card(modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.notification_warning_requests), color = MaterialTheme.colorScheme.onErrorContainer)
            TextButton(onClick = {
                when (warning) {
                    NotificationWarning.PERMISSION -> request()
                    NotificationWarning.APP_SETTINGS, NotificationWarning.CHANNEL_SETTINGS -> try {
                        context.startActivity(backend.settingsIntent(channel = warning == NotificationWarning.CHANNEL_SETTINGS))
                    } catch (_: RuntimeException) { }
                    NotificationWarning.NONE -> Unit
                }
            }) { Text(stringResource(R.string.notification_warning_turn_on)) }
        }
    }
}
