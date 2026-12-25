package dev.sebastiano.remozio.android.requests

import android.content.Context
import android.content.Intent
import androidx.core.net.toUri
import dev.sebastiano.remozio.android.MainActivity

/** The notification action that the user tapped. It chooses a control on the approval sheet and never decides anything. */
internal enum class NotificationChoice { APPROVE, DENY }

/** Explicit immutable PendingIntents use distinct data identities; extras never carry authority. */
internal object CommandNotificationIntents {
    const val OPEN_INBOX = "dev.sebastiano.remozio.android.OPEN_INBOX"
    const val OPEN_REQUEST = "dev.sebastiano.remozio.android.OPEN_REQUEST"
    const val APPROVE_REQUEST = "dev.sebastiano.remozio.android.APPROVE_REQUEST"
    const val DENY_REQUEST = "dev.sebastiano.remozio.android.DENY_REQUEST"
    fun inbox(context: Context) = Intent(context, MainActivity::class.java)
        .setAction(OPEN_INBOX).setData("remozio:inbox:v1".toUri())
        .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
    fun request(context: Context, target: CommandNotificationTarget, choice: NotificationChoice? = null) = Intent(context, ApprovalActivity::class.java)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        .setAction(when (choice) {
            NotificationChoice.APPROVE -> APPROVE_REQUEST
            NotificationChoice.DENY -> DENY_REQUEST
            null -> OPEN_REQUEST
        }).setData(target.encode().toUri())

    fun approvalTarget(intent: Intent): CommandNotificationTarget? = when (intent.action) {
        OPEN_REQUEST, APPROVE_REQUEST, DENY_REQUEST -> CommandNotificationTarget.decode(intent.dataString)
        else -> null
    }

    fun approvalChoice(intent: Intent): NotificationChoice? = approvalChoice(intent.action, intent.flags)
    /** Android can start the activity again from the list of recent apps with its old intent. That is not a new tap. */
    internal fun approvalChoice(action: String?, flags: Int): NotificationChoice? = when {
        flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0 -> null
        action == APPROVE_REQUEST -> NotificationChoice.APPROVE
        action == DENY_REQUEST -> NotificationChoice.DENY
        else -> null
    }
    fun receive(intent: Intent, navigation: CommandInboxNavigation) {
        when (intent.action) {
            OPEN_INBOX -> if (intent.dataString == "remozio:inbox:v1") navigation.request(null)
        }
    }
}
