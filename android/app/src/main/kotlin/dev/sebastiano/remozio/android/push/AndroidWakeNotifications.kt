package dev.sebastiano.remozio.android.push

import android.Manifest
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import dev.sebastiano.remozio.android.requests.APPROVAL_TIME_LIMIT_MILLIS
import dev.sebastiano.remozio.android.requests.CommandNotificationIntents
import dev.sebastiano.remozio.android.requests.CommandNotificationTarget
import dev.sebastiano.remozio.android.requests.CommandNotificationText
import dev.sebastiano.remozio.android.requests.CommandRequestNotice
import dev.sebastiano.remozio.android.requests.DenialResult
import dev.sebastiano.remozio.android.requests.NotificationChoice
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.widget.RequestsWidget
import dev.remozio.phone.push.PhoneWakeScheduler
import dev.remozio.phone.push.PushWakeRouter
import dev.remozio.phone.push.WakeEnrollment
import dev.remozio.phone.push.WakeNotificationResult
import dev.remozio.phone.push.WakeReceipt
import dev.remozio.phone.requests.ElapsedInstant
import dev.remozio.protocol.CborValue

/**
 * A push supplies only generic hints. Request text comes from an authenticated session.
 * A locked phone shows the generic public version of every notification that names a request.
 */
class AndroidWakeNotifications(
    context: Context,
    /** Runs after each post and each removal. Android can need a moment until [waiting] shows it. */
    private val changed: () -> Unit = {},
) {
    private val context = context.applicationContext
    private val manager = requireNotNull(this.context.getSystemService(NotificationManager::class.java))
    private val group = RequestNotificationGroup(::showSummary, { remove(SUMMARY_TAG) }) {
        try { manager.activeNotifications.any { it.tag == SUMMARY_TAG } } catch (_: RuntimeException) { false }
    }

    /** Requests that [cancelRecord] removed. Their connection asks for them later, and the user did not dismiss them. */
    private val removedWithRecord = mutableSetOf<String>()

    fun post(enrollment: WakeEnrollment, alert: Boolean): WakeNotificationResult = postGeneric(tag(enrollment), alert)

    /** The silent note while the app fetches. A blocked results channel does not stop later alerts, so it is no failure. */
    internal fun postChecking(recordID: CborValue.Bytes): WakeNotificationResult = publish {
        if (isBlocked(RequestNotificationChannel.RESULTS_ID)) return@publish
        manager.notify(checkingTag(recordID), NOTIFICATION_ID, builder(RequestNotificationChannel.RESULTS_ID, inbox())
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(context.getString(R.string.request_notification_checking))
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true).setSilent(true).setTimeoutAfter(CHECKING_LIFETIME_MILLIS).build())
    }

    /** Replaces the silent note after a slow or failed fetch. */
    internal fun postGeneric(recordID: CborValue.Bytes, alert: Boolean): WakeNotificationResult {
        val result = postGeneric(recordTag(recordID), alert)
        if (result == WakeNotificationResult.POSTED) remove(checkingTag(recordID))
        return result
    }

    internal fun clearHints(recordID: CborValue.Bytes) {
        remove(checkingTag(recordID))
        remove(recordTag(recordID))
    }

    /** The app does not know the request, so the alert stays for as long as a request can be open. */
    private fun postGeneric(tag: String, alert: Boolean) = publish {
        manager.notify(tag, NOTIFICATION_ID, builder(RequestNotificationChannel.ID, inbox())
            .setContentTitle(context.getString(R.string.request_notification_generic_title))
            .setContentText(context.getString(R.string.request_notification_generic))
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true).setOnlyAlertOnce(!alert).setSilent(!alert).setTimeoutAfter(APPROVAL_TIME_LIMIT_MILLIS)
            .prominent().build())
    }

    /** Request posts and removals are ordered, so removing an old summary cannot remove a newer request. */
    @Synchronized
    internal fun postRequest(notice: CommandRequestNotice): WakeNotificationResult {
        val generic = recordTag(notice.target.recordID)
        val tag = requestTag(notice.target)
        val visible = try { manager.activeNotifications.filter { it.id == NOTIFICATION_ID }.map { it.tag }.toSet() }
            catch (_: RuntimeException) { emptySet() }
        // The user dismissed it. The request stays pending in the app.
        if (notice.update && tag !in visible) return WakeNotificationResult.POSTED
        val result = publish {
            manager.notify(tag, NOTIFICATION_ID, request(notice, alert = notice.alert && generic !in visible))
        }
        if (result == WakeNotificationResult.POSTED) {
            // Only a new request answers the generic alert. A repeated one may not be what the Mac asked for.
            if (notice.alert) try { remove(generic) } catch (_: RuntimeException) { }
            removedWithRecord -= tag
            group.add(tag, SystemClock.elapsedRealtime(), notice.lifetimeMillis)
        }
        return result
    }

    /** Silent, and without the command. A repeated post replaces the text. */
    internal fun postMissed(target: CommandNotificationTarget, mac: String, expired: Boolean): Boolean = publish {
        val text = if (expired) R.string.request_missed_expired else R.string.request_missed_unchecked
        manager.notify(missedTag(target), NOTIFICATION_ID, builder(RequestNotificationChannel.RESULTS_ID, inbox())
            .setContentTitle(context.getString(R.string.request_missed_title, mac))
            .setContentText(context.getString(text))
            .setStyle(NotificationCompat.BigTextStyle().bigText(context.getString(text)))
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(builder(RequestNotificationChannel.RESULTS_ID, inbox())
                .setContentTitle(context.getString(R.string.request_missed_public_title))
                .setContentText(context.getString(R.string.request_missed_public))
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC).build())
            .setAutoCancel(true).setOnlyAlertOnce(true).setSilent(true).setTimeoutAfter(MISSED_LIFETIME_MILLIS).build())
    } == WakeNotificationResult.POSTED

    /** A denial that the Mac did not confirm. Silent, and without the command. */
    internal fun postDenialFailed(target: CommandNotificationTarget, mac: String?, result: DenialResult): WakeNotificationResult = publish {
        val text = context.getString(when (result) {
            DenialResult.TOO_LATE -> R.string.request_denial_too_late
            DenialResult.NOT_DELIVERED -> R.string.request_denial_not_delivered
            else -> R.string.request_denial_unconfirmed
        })
        val publicTitle = context.getString(R.string.request_denial_public_title)
        manager.notify(denialTag(target), NOTIFICATION_ID, builder(RequestNotificationChannel.RESULTS_ID, inbox())
            .setContentTitle(mac?.let { context.getString(R.string.request_denial_title, it) } ?: publicTitle)
            .setContentText(text).setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(builder(RequestNotificationChannel.RESULTS_ID, inbox())
                .setContentTitle(publicTitle).setContentText(context.getString(R.string.request_missed_public))
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC).build())
            .setAutoCancel(true).setOnlyAlertOnce(true).setTimeoutAfter(MISSED_LIFETIME_MILLIS).build())
    }

    /** The requests of one pairing that Android shows, also those that an earlier process posted. */
    internal fun shownRequests(recordID: CborValue.Bytes): List<CommandNotificationTarget> = try {
        val prefix = recordTag(recordID) + ".request."
        manager.activeNotifications.filter { it.id == NOTIFICATION_ID && it.tag?.startsWith(prefix) == true }
            .mapNotNull { CommandNotificationTarget.decode(it.tag.removePrefix(prefix)) }
    } catch (_: RuntimeException) { emptyList() }

    /** What the notifications say about waiting requests. An alert without a request says only that something waits. */
    internal fun waiting(): WaitingAlerts {
        val shown = waitingTags()
        val requests = shown.count { ".request." in it }
        return WaitingAlerts(requests, unnamed = shown.size > requests)
    }

    /** Which of these pairings an alert about a waiting request belongs to. */
    internal fun waitingRecords(recordIDs: Collection<CborValue.Bytes>): Set<CborValue.Bytes> {
        val shown = waitingTags()
        return recordIDs.filter { id -> recordTag(id).let { tag -> shown.any { it == tag || it.startsWith("$tag.request.") } } }.toSet()
    }

    private fun waitingTags(): List<String> = try {
        manager.activeNotifications.filter {
            it.id == NOTIFICATION_ID && it.notification.channelId == RequestNotificationChannel.ID && it.tag != SUMMARY_TAG
        }.map { it.tag.orEmpty() }
    } catch (_: RuntimeException) { emptyList() }

    private fun remove(tag: String) { manager.cancel(tag, NOTIFICATION_ID); changed() }

    /** An unknown state counts as removed, so a dismissed notification never comes back. */
    internal fun isMissedShown(target: CommandNotificationTarget): Boolean = try {
        manager.activeNotifications.any { it.id == NOTIFICATION_ID && it.tag == missedTag(target) }
    } catch (_: RuntimeException) { false }

    internal fun cancelMissed(target: CommandNotificationTarget) = remove(missedTag(target))

    private fun request(notice: CommandRequestNotice, alert: Boolean): Notification {
        val text = notice.text
        val command = when (val command = text.command) {
            is CommandNotificationText.Command.Whole -> listOf(command.text)
            is CommandNotificationText.Command.Shortened -> listOfNotNull(
                command.executable ?: context.getString(R.string.request_notification_long_command),
                command.arguments.takeIf { it > 0 }?.let {
                    context.resources.getQuantityString(R.plurals.request_notification_arguments, it, it)
                })
        }
        val folder = text.folder?.let { context.getString(R.string.request_notification_folder, it) }
            ?: context.getString(R.string.request_notification_long_folder)
        val title = if (text.user != null) context.getString(R.string.request_notification_title, text.user, text.mac)
            else context.getString(R.string.request_notification_title_uid, text.uid.toString(), text.mac)
        return builder(RequestNotificationChannel.ID, CommandNotificationIntents.request(context, notice.target))
            .setContentTitle(title)
            // The collapsed view ends at the first line break, which would hide the number of arguments.
            .setContentText(command.joinToString(" "))
            .setStyle(NotificationCompat.BigTextStyle().bigText((command + folder).joinToString("\n")))
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(builder(RequestNotificationChannel.ID, inbox())
                .setContentTitle(context.getString(R.string.request_notification_public_title))
                .setContentText(context.getString(R.string.request_notification_public))
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC).build())
            .addAction(action(R.string.approval_deny, notice.target, NotificationChoice.DENY))
            .addAction(if (text.showsWholeCommand) action(R.string.command_action_approve, notice.target, NotificationChoice.APPROVE)
                else action(R.string.request_notification_review, notice.target, null))
            // The command must not leave this phone, for example to a watch.
            .setLocalOnly(true)
            .setOnlyAlertOnce(true).setSilent(!alert)
            .setGroup(GROUP).setGroupAlertBehavior(NotificationCompat.GROUP_ALERT_CHILDREN)
            .apply {
                if (notice.countdown) {
                    val deadline = System.currentTimeMillis() + notice.lifetimeMillis
                    setWhen(deadline).setShowWhen(true).setUsesChronometer(true).setChronometerCountDown(true)
                    setSortKey(deadline.toString().padStart(20, '0'))
                } else setShowWhen(false)
            }
            .setTimeoutAfter(notice.lifetimeMillis).prominent().build()
    }

    private fun showSummary(count: Int, lifetimeMillis: Long) {
        publish {
            manager.notify(SUMMARY_TAG, NOTIFICATION_ID, builder(RequestNotificationChannel.ID, inbox())
                .setContentTitle(context.resources.getQuantityString(R.plurals.request_notification_summary, count, count))
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC).setLocalOnly(true)
                .setGroup(GROUP).setGroupSummary(true).setGroupAlertBehavior(NotificationCompat.GROUP_ALERT_CHILDREN)
                .setOnlyAlertOnce(true).setSilent(true).setShowWhen(false).setTimeoutAfter(lifetimeMillis).build())
        }
    }

    /**
     * Something waits for the owner's decision. It is ongoing, so "Clear all" keeps it, and Android can show it as a
     * Live Update: first in the shade, on the lock screen and as a chip in the status bar. The user can turn that off.
     */
    private fun NotificationCompat.Builder.prominent() = setOngoing(true).setRequestPromotedOngoing(true)

    /** Explicit immutable intents only. */
    private fun builder(channel: String, open: Intent) = NotificationCompat.Builder(context, channel)
        .setSmallIcon(R.drawable.ic_notification)
        .setCategory(NotificationCompat.CATEGORY_STATUS)
        .setContentIntent(pending(open))
        // Android sends it when the user dismisses the notification or its time runs out. A removal by the app does not.
        .apply { if (channel == RequestNotificationChannel.ID) setDeleteIntent(RequestsWidget.refreshIntent(context)) }
    private fun pending(open: Intent) =
        PendingIntent.getActivity(context, 0, open, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    /** An action only opens the approval sheet. On a locked phone Android asks for the unlock first. */
    private fun action(label: Int, target: CommandNotificationTarget, choice: NotificationChoice?) =
        NotificationCompat.Action.Builder(0, context.getString(label),
            pending(CommandNotificationIntents.request(context, target, choice)))
            .setAuthenticationRequired(true).setShowsUserInterface(true).setAllowGeneratedReplies(false).build()
    private fun inbox() = CommandNotificationIntents.inbox(context)
    private fun isBlocked(channel: String) =
        manager.getNotificationChannel(channel)?.importance == NotificationManager.IMPORTANCE_NONE

    private fun publish(notify: () -> Unit): WakeNotificationResult {
        if (context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            return WakeNotificationResult.PERMISSION_DENIED
        }
        if (!manager.areNotificationsEnabled()) return WakeNotificationResult.APP_DISABLED
        return try {
            RequestNotificationChannel.ensure(context, manager)
            if (isBlocked(RequestNotificationChannel.ID)) return WakeNotificationResult.CHANNEL_DISABLED
            notify()
            changed()
            WakeNotificationResult.POSTED
        } catch (_: SecurityException) {
            WakeNotificationResult.PERMISSION_DENIED
        } catch (_: RuntimeException) {
            WakeNotificationResult.FAILED
        }
    }

    /** Returns false when the user or its timeout already removed the notification. An unknown state counts as shown. */
    @Synchronized
    internal fun cancelRequest(target: CommandNotificationTarget): Boolean {
        val tag = requestTag(target)
        val shown = removedWithRecord.remove(tag) || try { manager.activeNotifications.any { it.id == NOTIFICATION_ID && it.tag == tag } } catch (_: RuntimeException) { true }
        remove(tag)
        group.remove(SystemClock.elapsedRealtime()) { it == tag }
        return shown
    }
    fun cancel(enrollment: WakeEnrollment) { remove(tag(enrollment)) }
    @Synchronized
    internal fun cancelRecord(recordID: CborValue.Bytes) {
        val prefix = recordTag(recordID)
        fun matches(tag: String?) = tag == prefix || tag?.startsWith("$prefix.") == true
        manager.activeNotifications.filter { it.id == NOTIFICATION_ID && matches(it.tag) }
            .forEach {
                if (it.tag.startsWith("$prefix.request.")) removedWithRecord += it.tag
                remove(it.tag)
            }
        group.remove(SystemClock.elapsedRealtime(), ::matches)
    }
    private fun requestTag(target: CommandNotificationTarget) = recordTag(target.recordID) + ".request." + target.encode()
    private fun missedTag(target: CommandNotificationTarget) = recordTag(target.recordID) + ".missed." + target.encode()
    private fun denialTag(target: CommandNotificationTarget) = recordTag(target.recordID) + ".denial." + target.encode()
    private fun checkingTag(recordID: CborValue.Bytes) = recordTag(recordID) + ".checking"
    private fun recordTag(recordID: CborValue.Bytes): String {
        val bytes = recordID.copyBytes(); require(bytes.size == 16)
        return "remozio.wake.record." + bytes.joinToString("") { "%02x".format(it.toInt() and 255) }
    }
    fun cancelAll(): Boolean = try {
        manager.activeNotifications.filter { it.id == NOTIFICATION_ID && it.tag?.startsWith("remozio.wake.") == true }
            .forEach { remove(it.tag) }
        true
    } catch (_: RuntimeException) { false }

    private fun tag(enrollment: WakeEnrollment): String = "remozio.wake." +
        enrollment.notificationTag.copyBytes().joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private companion object {
        const val NOTIFICATION_ID = 1
        const val CHECKING_LIFETIME_MILLIS = 60_000L
        const val MISSED_LIFETIME_MILLIS = 43_200_000L
        const val GROUP = "remozio.requests"
        const val SUMMARY_TAG = "remozio.wake.requests"
    }
}

/** [unnamed] is true while an alert waits whose request the phone does not know yet. */
internal data class WaitingAlerts(val requests: Int, val unnamed: Boolean)

/** Own alongside the same process-local router and scheduler, within an admitted Android work window. */
class AndroidPushWakeReceiver(
    private val router: PushWakeRouter,
    private val notifications: AndroidWakeNotifications,
    private val clockEpoch: Long,
    private val scheduler: PhoneWakeScheduler,
) {
    fun receive(data: Map<String, String>): WakeReceipt = router.receive(data,
        { ElapsedInstant(clockEpoch, SystemClock.elapsedRealtime().toULong()) }, notifications::post).also { scheduler.signal() }

    fun remove(enrollment: WakeEnrollment): Boolean {
        if (!router.remove(enrollment)) return false
        scheduler.signal()
        notifications.cancel(enrollment)
        return true
    }
}
