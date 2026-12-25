package dev.sebastiano.remozio.android.requests

import android.content.Intent
import kotlin.test.*
import org.junit.Test

class NotificationChoiceTest {
    private val both = CommandActionAvailability(execute = true, decline = true)
    private fun step(choice: NotificationChoice, stage: CommandActionStage = CommandActionStage.IDLE, answered: Boolean = false,
                     mayChoose: Boolean = true, availability: CommandActionAvailability = both, requiresReview: Boolean = false) =
        notificationChoiceStep(choice, stage, answered, mayChoose, availability, requiresReview)

    @Test fun onlyTheTwoActionsCarryAChoiceAndAnOldIntentCarriesNone() {
        assertEquals(NotificationChoice.APPROVE, CommandNotificationIntents.approvalChoice(CommandNotificationIntents.APPROVE_REQUEST, 0))
        assertEquals(NotificationChoice.DENY, CommandNotificationIntents.approvalChoice(CommandNotificationIntents.DENY_REQUEST, 0))
        for (action in listOf(CommandNotificationIntents.OPEN_REQUEST, CommandNotificationIntents.OPEN_INBOX, null)) {
            assertNull(CommandNotificationIntents.approvalChoice(action, 0))
        }
        for (action in listOf(CommandNotificationIntents.APPROVE_REQUEST, CommandNotificationIntents.DENY_REQUEST)) {
            assertNull(CommandNotificationIntents.approvalChoice(action, Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY or Intent.FLAG_ACTIVITY_NEW_TASK))
        }
    }

    @Test fun aChoiceWaitsUntilTheSheetCanDecide() {
        for (choice in NotificationChoice.entries) {
            assertEquals(ChoiceStep.WAIT, step(choice, mayChoose = false))
            assertEquals(ChoiceStep.WAIT, step(choice, availability = CommandActionAvailability(execute = false, decline = false)))
            assertEquals(ChoiceStep.RUN, step(choice))
        }
        assertEquals(ChoiceStep.RUN, step(NotificationChoice.DENY, availability = CommandActionAvailability(execute = false, decline = true)))
    }

    @Test fun approveNeedsTheWholeCommandOnTheSheetAndDenyDoesNot() {
        assertEquals(ChoiceStep.WAIT, step(NotificationChoice.APPROVE, requiresReview = true))
        assertEquals(ChoiceStep.RUN, step(NotificationChoice.DENY, requiresReview = true))
    }

    @Test fun denyClosesAnOpenPromptAndApproveDoesNotStartASecondOne() {
        for (stage in listOf(CommandActionStage.PREPARING, CommandActionStage.BIOMETRIC)) {
            assertEquals(ChoiceStep.STOP_PROMPT, step(NotificationChoice.DENY, stage, mayChoose = false))
            assertEquals(ChoiceStep.DROP, step(NotificationChoice.APPROVE, stage, mayChoose = false))
        }
    }

    @Test fun aChoiceNeverFollowsAnAnswerThatExists() {
        for (choice in NotificationChoice.entries) {
            for (stage in CommandActionStage.entries) assertEquals(ChoiceStep.DROP, step(choice, stage, answered = true, mayChoose = false))
        }
    }
}
