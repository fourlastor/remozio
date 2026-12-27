package dev.sebastiano.remozio.android

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Icon
import androidx.compose.runtime.key
import androidx.compose.ui.res.painterResource
import dev.sebastiano.remozio.android.ui.Edge
import dev.sebastiano.remozio.android.ui.Place
import dev.sebastiano.remozio.android.ui.RowsHeading
import dev.sebastiano.remozio.android.ui.TabPage
import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import dev.sebastiano.remozio.android.audit.AuditWorkSettingsCard
import dev.sebastiano.remozio.android.push.AndroidNotificationSetup
import dev.sebastiano.remozio.android.push.FCMClientSettingsCard
import dev.sebastiano.remozio.android.push.LocalNotificationResult
import dev.sebastiano.remozio.android.push.NotificationAccess
import dev.sebastiano.remozio.android.push.NotificationWarning
import dev.sebastiano.remozio.android.push.PushRegistrationStatusCard
import dev.sebastiano.remozio.android.push.PushRegistrationWorkSettingsCard
import dev.sebastiano.remozio.android.push.WakeWorkSettingsCard
import dev.sebastiano.remozio.android.push.canTest
import dev.sebastiano.remozio.android.push.notificationPermissionNeedsSettings
import dev.sebastiano.remozio.android.push.notificationWarning
import dev.sebastiano.remozio.android.push.rememberNotificationAccess
import dev.sebastiano.remozio.android.push.rememberNotificationPermissionRequest
import dev.sebastiano.remozio.android.routing.RoutingWorkSettingsCard
import dev.sebastiano.remozio.android.transport.LocalNetworkTimeoutCard
import dev.sebastiano.remozio.android.ui.ListRow
import dev.sebastiano.remozio.android.ui.SubPage
import dev.sebastiano.remozio.android.ui.activity
import dev.sebastiano.remozio.android.updates.UpdateStatusCard
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** A longer row puts its value too far from its name. */
private val SettingsWidth = 640.dp

private enum class SettingsPage { ADVANCED, UPDATES }

@Composable
internal fun SettingsScreen() {
    var page by rememberSaveable { mutableStateOf<SettingsPage?>(null) }
    when (page) {
        SettingsPage.ADVANCED -> SubPage(stringResource(R.string.settings_advanced), onBack = { page = null }, maxWidth = SettingsWidth) {
            LocalNetworkTimeoutCard()
            PushRegistrationStatusCard()
            FCMClientSettingsCard()
            PushRegistrationWorkSettingsCard()
            WakeWorkSettingsCard()
            RoutingWorkSettingsCard()
            AuditWorkSettingsCard()
            DevelopmentTools()
        }
        SettingsPage.UPDATES -> SubPage(stringResource(R.string.app_updates), onBack = { page = null }, maxWidth = SettingsWidth) { UpdateStatusCard() }
        null -> SettingsHome(onAdvanced = { page = SettingsPage.ADVANCED }, onUpdates = { page = SettingsPage.UPDATES })
    }
}

@Composable
private fun SettingsHome(onAdvanced: () -> Unit, onUpdates: () -> Unit) {
    val context = LocalContext.current
    val backend = remember(context.applicationContext) { AndroidNotificationSetup(context) }
    val scope = rememberCoroutineScope()
    val update by (context.applicationContext as RemozioApplication).updates.state.collectAsStateWithLifecycle()
    var refresh by remember { mutableIntStateOf(0) }
    var testing by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<Int?>(null) }
    var test by remember { mutableStateOf<LocalNotificationResult?>(null) }
    val access = rememberNotificationAccess(refresh)
    val requestPermission = rememberNotificationPermissionRequest { refresh++ }
    val network = rememberLocalNetworkAccess { problem = R.string.lan_settings_failed }
    fun open(channel: Boolean) {
        problem = null
        try { context.startActivity(backend.settingsIntent(channel)) }
        catch (_: RuntimeException) { problem = R.string.notification_action_failed }
    }
    SettingsRows(access, networkAllowed = network.allowed, version = update.installedVersion,
        updateWaits = update.readyVersion != null || update.offered != null, test = test, problem = problem,
        onNotifications = {
            when (notificationWarning(access)) {
                NotificationWarning.PERMISSION -> requestPermission()
                NotificationWarning.CHANNEL_SETTINGS -> open(channel = true)
                NotificationWarning.APP_SETTINGS, NotificationWarning.NONE -> open(channel = false)
            }
        },
        onAlertStyle = { open(channel = true) },
        onTest = {
            if (!testing) scope.launch {
                testing = true
                try { test = withContext(Dispatchers.IO) { backend.postLocalTest() } } finally { testing = false; refresh++ }
            }
        },
        onNetwork = { problem = null; network.change() }, onAdvanced = onAdvanced, onUpdates = onUpdates)
}

private class Setting(val name: Int, val icon: Int, val onClick: () -> Unit, val value: String? = null, val support: String? = null, val warn: Boolean = false, val live: Boolean = false)

/** Each row names one setting and its value now. The caller reads the values and does the work. */
@Composable
internal fun SettingsRows(access: NotificationAccess?, networkAllowed: Boolean?, version: String?, updateWaits: Boolean, test: LocalNotificationResult?,
    problem: Int?, onNotifications: () -> Unit, onAlertStyle: () -> Unit, onTest: () -> Unit, onNetwork: () -> Unit, onAdvanced: () -> Unit, onUpdates: () -> Unit) {
    val off = notificationWarning(access) != NotificationWarning.NONE
    TabPage(stringResource(R.string.nav_settings)) { insets ->
        Column(Modifier.padding(insets).fillMaxSize().verticalScroll(rememberScrollState())) {
            Column(Modifier.widthIn(max = SettingsWidth).fillMaxWidth().padding(start = Edge, end = Edge, bottom = 24.dp)) {
                problem?.let { Text(stringResource(it), Modifier.padding(horizontal = Edge, vertical = 8.dp).semantics { liveRegion = LiveRegionMode.Polite }, color = MaterialTheme.colorScheme.error) }
                RowsHeading(stringResource(R.string.nav_requests))
                Settings(listOfNotNull(
                    Setting(R.string.notification_settings_title, R.drawable.ic_notifications, onNotifications, warn = off || access == NotificationAccess.UNAVAILABLE,
                        support = if (off) stringResource(R.string.notification_warning_requests) else null, value = when {
                            access == null -> null
                            access == NotificationAccess.UNAVAILABLE -> stringResource(R.string.settings_unknown)
                            else -> stringResource(if (off || access == NotificationAccess.CHANNEL_MISSING) R.string.settings_off else R.string.settings_on)
                        }),
                    if (access?.canTest == true) Setting(R.string.settings_alert_style, R.drawable.ic_alert, onAlertStyle,
                        stringResource(if (access == NotificationAccess.QUIET) R.string.settings_alert_quiet else R.string.settings_alert_urgent)) else null,
                    if (access?.canTest == true) Setting(R.string.notification_local_test, R.drawable.ic_send, onTest, support = test?.let { stringResource(testLabel(it)) }, live = true) else null,
                    Setting(R.string.lan_title, R.drawable.ic_network, onNetwork, networkAllowed?.let { stringResource(if (it) R.string.settings_allowed else R.string.settings_off) },
                        support = if (networkAllowed == false) stringResource(R.string.lan_not_allowed) else null),
                ))
                RowsHeading(stringResource(R.string.settings_app))
                Settings(listOf(
                    Setting(R.string.app_updates, R.drawable.ic_update, onUpdates, support = if (updateWaits) stringResource(R.string.settings_update_waits) else null),
                    Setting(R.string.settings_advanced, R.drawable.ic_advanced, onAdvanced),
                ))
                if (version != null) Text(stringResource(R.string.settings_version, version), Modifier.padding(horizontal = Edge, vertical = 16.dp),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun Settings(rows: List<Setting>) = rows.forEachIndexed { index, row -> key(row.name) {
    ListRow(stringResource(row.name), if (row.live) Modifier.semantics { liveRegion = LiveRegionMode.Polite } else Modifier, Place(index, rows.size), minHeight = 56.dp,
        support = row.support, onClick = row.onClick, mark = { Icon(painterResource(row.icon), null, tint = MaterialTheme.colorScheme.onSurfaceVariant) },
        end = row.value?.let { { Text(it, style = MaterialTheme.typography.bodySmall, color = if (row.warn) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant) } })
} }

private fun testLabel(result: LocalNotificationResult): Int = when (result) {
    LocalNotificationResult.SUBMITTED -> R.string.notification_test_submitted
    LocalNotificationResult.BLOCKED -> R.string.notification_test_blocked
    LocalNotificationResult.FAILED -> R.string.notification_action_failed
}

private class LocalNetworkAccess(val allowed: Boolean?, val change: () -> Unit)

/** Android asks once or twice. After that, and to turn access off, only the app permissions of the phone can change it. */
@Composable
private fun rememberLocalNetworkAccess(onFailure: () -> Unit): LocalNetworkAccess {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var refresh by remember { mutableIntStateOf(0) }
    var allowed by remember { mutableStateOf<Boolean?>(null) }
    LaunchedEffect(lifecycle, refresh) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            allowed = context.checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED
            awaitCancellation()
        }
    }
    fun openPermissions() = try { context.openAppPermissions() } catch (_: RuntimeException) { onFailure() }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        val rationale = context.activity()?.shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_LOCAL_NETWORK) == true
        if (notificationPermissionNeedsSettings(granted, rationale)) openPermissions()
        refresh++
    }
    return LocalNetworkAccess(allowed) {
        if (allowed == false) try { permission.launch(Manifest.permission.ACCESS_LOCAL_NETWORK) } catch (_: RuntimeException) { onFailure() }
        else openPermissions()
    }
}

private fun Context.openAppPermissions() =
    startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null)))
