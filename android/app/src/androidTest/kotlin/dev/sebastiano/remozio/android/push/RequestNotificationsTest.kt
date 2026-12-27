package dev.sebastiano.remozio.android.push

import android.Manifest
import android.app.Notification
import android.app.NotificationManager
import android.content.pm.PackageManager
import android.os.SystemClock
import android.service.notification.StatusBarNotification
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.WorkInfo
import androidx.work.WorkManager
import dev.remozio.phone.push.WakeNotificationResult
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.requests.ApprovalActivity
import dev.sebastiano.remozio.android.requests.CommandNotificationTarget
import dev.sebastiano.remozio.android.requests.CommandNotificationText
import dev.sebastiano.remozio.android.requests.CommandNotificationText.Command
import dev.sebastiano.remozio.android.requests.CommandRequestNotice
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** Posts fabricated requests and reads back what Android holds. The IDs select no real request. */
class RequestNotificationsTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext.applicationContext
    private val manager = context.getSystemService(NotificationManager::class.java)
    private val publisher = AndroidWakeNotifications(context) { }
    private val record = id(1)

    private fun id(value: Int, size: Int = 16) = CborValue.Bytes(ByteArray(size) { value.toByte() })
    private fun notice(request: Int, command: Command = Command.Whole("/usr/bin/id -u"), user: String? = "root",
                       lifetime: Long = 60_000, countdown: Boolean = true, update: Boolean = false, alert: Boolean = !update) = CommandRequestNotice(
        CommandNotificationTarget(record, id(2), id(3), id(4), id(request), id(request, 32)),
        CommandNotificationText(501u, user, "Studio", command, "/Users/alex/projects/app"), lifetime, countdown, update, alert)
    private fun posted() = manager.activeNotifications.filter { it.tag?.startsWith("remozio.wake.") == true }
    private fun await(what: String, condition: (List<StatusBarNotification>) -> Boolean): List<StatusBarNotification> {
        val end = SystemClock.elapsedRealtime() + 5_000
        while (SystemClock.elapsedRealtime() < end) { posted().let { if (condition(it)) return it }; SystemClock.sleep(20) }
        throw AssertionError("$what: ${posted().map { it.notification.title() }}")
    }
    private fun Notification.title() = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()
    private fun Notification.text() = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()
    private fun Notification.bigText() = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
    /** Android drops updates from an app that posts more than about 5 times in a second, as these tests do. */
    private fun settle() = SystemClock.sleep(1_500)
    private fun post(notice: CommandRequestNotice) = assertEquals(WakeNotificationResult.POSTED, publisher.postRequest(notice))

    @Before fun allow() {
        instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        publisher.cancelAll(); await("empty") { it.isEmpty() }
    }
    @After fun clear() { publisher.cancelRecord(record); publisher.cancelAll() }

    @Test fun aRequestShowsTheSignedTextACountdownAndAGenericPublicVersion() {
        val before = System.currentTimeMillis()
        post(notice(7))
        val value = await("request") { it.size == 1 }.single().notification
        assertEquals("Run as root on Studio?", value.title())
        assertEquals("/usr/bin/id -u", value.text())
        assertEquals("/usr/bin/id -u\nin /Users/alex/projects/app", value.bigText())
        assertEquals(RequestNotificationChannel.ID, value.channelId)
        assertTrue(value.extras.getBoolean(Notification.EXTRA_SHOW_CHRONOMETER))
        assertTrue(value.extras.getBoolean(Notification.EXTRA_CHRONOMETER_COUNT_DOWN))
        assertTrue(value.`when` in before + 60_000..System.currentTimeMillis() + 60_000)
        assertEquals(Notification.VISIBILITY_PRIVATE, value.visibility)
        assertTrue("The command stays on the phone", value.flags and Notification.FLAG_LOCAL_ONLY != 0)
        val public = value.publicVersion
        assertEquals("Approval request", public.title()); assertEquals("Unlock to see the request.", public.text())
        assertNull(public.bigText())
        // Neither version shows an identifier.
        val shown = listOf(value, public).flatMap { listOf(it.title(), it.text(), it.bigText()) }.joinToString()
        assertFalse(shown.contains("0707")); assertFalse(shown.contains("remozio:"))
    }

    /** Android checks the style, the title and the group before it accepts a Live Update. */
    private fun assertProminent(value: Notification) {
        assertTrue("Clear all keeps it", value.flags and Notification.FLAG_ONGOING_EVENT != 0)
        assertTrue("Android can promote it", value.hasPromotableCharacteristics())
        assertTrue(value.extras.getBoolean(Notification.EXTRA_REQUEST_PROMOTED_ONGOING))
    }

    @Test fun everythingThatWaitsForADecisionIsOngoingAndAsksForPromotion() {
        assertEquals(PackageManager.PERMISSION_GRANTED,
            context.checkSelfPermission(Manifest.permission.POST_PROMOTED_NOTIFICATIONS))
        publisher.postGeneric(record, true)
        assertProminent(await("generic") { it.size == 1 }.single().notification)
        post(notice(7)); post(notice(8, Command.Shortened("/bin/echo", 1)))
        val requests = await("requests") { rows ->
            rows.size == 3 && rows.none { it.notification.title() == "A Mac needs your approval" }
        }.map { it.notification }
            .filter { it.flags and Notification.FLAG_GROUP_SUMMARY == 0 }
        assertEquals(2, requests.size); requests.forEach(::assertProminent)
        settle()
        publisher.postMissed(missed(9), "Studio", expired = true)
        val missed = await("missed") { rows -> rows.any { it.notification.title() == "Missed request from Studio" } }
            .single { it.notification.title() == "Missed request from Studio" }.notification
        assertEquals("Nothing waits any more", 0, missed.flags and Notification.FLAG_ONGOING_EVENT)
    }

    @Test fun theShortFormNamesTheArgumentCountAndAnUnnamedUserShowsItsNumber() {
        post(notice(7, Command.Shortened("/bin/echo", 1), user = null, countdown = false))
        val value = await("request") { it.size == 1 }.single().notification
        assertEquals("Run as user 501 on Studio?", value.title())
        assertEquals("/bin/echo and 1 argument", value.text())
        assertEquals("/bin/echo\nand 1 argument\nin /Users/alex/projects/app", value.bigText())
        assertFalse(value.extras.getBoolean(Notification.EXTRA_SHOW_CHRONOMETER))
        assertFalse(value.extras.getBoolean(Notification.EXTRA_SHOW_WHEN))
        post(notice(8, Command.Shortened(null, 12)))
        assertTrue(await("second") { rows -> rows.any { it.notification.text()?.endsWith("and 12 arguments") == true } }.isNotEmpty())
    }

    @Test fun theActionsNeedAnUnlockedPhoneAndOnlyAWholeCommandOffersApprove() {
        post(notice(7)); post(notice(8, Command.Shortened("/bin/echo", 1)))
        val rows = await("both") { rows -> rows.count { it.notification.actions?.size == 2 } == 2 }
        val whole = rows.single { it.notification.text() == "/usr/bin/id -u" }.notification
        val short = rows.single { it.notification.text() == "/bin/echo and 1 argument" }.notification
        assertEquals(listOf("Deny", "Approve"), whole.actions.map { it.title.toString() })
        assertEquals(listOf("Deny", "Review"), short.actions.map { it.title.toString() })
        val actions = whole.actions + short.actions
        assertTrue(actions.all { it.isAuthenticationRequired })
        assertTrue(actions.all { it.actionIntent.isImmutable && it.actionIntent.isActivity && it.actionIntent.creatorPackage == context.packageName })
        assertEquals("Review does the same as a tap on the notification", short.contentIntent, short.actions[1].actionIntent)
        assertEquals("Every other intent is different", 5,
            (actions.map { it.actionIntent } + whole.contentIntent + short.contentIntent).toSet().size)
        assertNull("The lock screen version offers no action", whole.publicVersion.actions)
        val approval = context.packageManager.getActivityInfo(android.content.ComponentName(context, ApprovalActivity::class.java), 0)
        assertFalse("Another app cannot start it", approval.exported)
    }

    @Test fun aSummaryAppearsWithTheSecondRequestAndItsRemovalNeverTakesARequestAway() {
        post(notice(7, lifetime = 60_000)); post(notice(8, lifetime = 30_000))
        val rows = await("summary") { it.size == 3 }.map { it.notification }
        val summary = rows.single { it.flags and Notification.FLAG_GROUP_SUMMARY != 0 }
        assertEquals("2 approval requests", summary.title())
        val children = rows - summary
        assertTrue(children.all { it.group == summary.group })
        assertEquals(children.sortedBy { it.`when` }, children.sortedBy { it.sortKey })
        settle()
        publisher.cancelRequest(notice(8).target)
        // Android removes the request first and updates the summary a moment later.
        val left = setOf("Run as root on Studio?", "1 approval request")
        await("one request") { rows -> rows.size == 2 && rows.map { it.notification.title() }.toSet() == left }
        SystemClock.sleep(500); assertEquals(2, posted().size)
        // A new process does not know the old summary, and still keeps a new request.
        val restarted = AndroidWakeNotifications(context) { }
        restarted.postRequest(notice(9)); await("restarted") { it.size == 3 }
        restarted.cancelRequest(notice(9).target); publisher.cancelRequest(notice(7).target)
        await("none") { it.isEmpty() }
    }

    @Test fun aGenericAlertStaysForTheWholeApprovalTimeAndTheSilentNoteForAMinute() {
        assertEquals(WakeNotificationResult.POSTED, publisher.postChecking(record))
        assertEquals(60_000L, await("note") { it.size == 1 }.single().notification.timeoutAfter)
        assertEquals(WakeNotificationResult.POSTED, publisher.postGeneric(record, true))
        val alert = await("alert") { rows -> rows.singleOrNull()?.notification?.channelId == RequestNotificationChannel.ID }.single()
        assertEquals(300_000L, alert.notification.timeoutAfter)
    }

    @Test fun anUpdateDoesNotBringBackADismissedRequest() {
        post(notice(7)); val shown = await("request") { it.size == 1 }.single()
        settle(); post(notice(7, lifetime = 20_000, update = true))
        await("update") { rows -> rows.singleOrNull()?.notification?.`when`?.let { it < shown.notification.`when` } == true }
        manager.cancel(shown.tag, shown.id); await("dismissed") { it.isEmpty() }
        settle(); post(notice(7, lifetime = 10_000, update = true)); SystemClock.sleep(500)
        assertTrue(posted().isEmpty())
    }

    @Test fun removingARequestTellsWhetherTheUserDismissedItAndARepeatIsSilent() {
        post(notice(7)); await("request") { it.size == 1 }
        assertTrue(publisher.cancelRequest(notice(7).target)); await("removed") { it.isEmpty() }
        assertEquals(WakeNotificationResult.POSTED, publisher.postGeneric(record, true)); await("generic") { it.size == 1 }
        post(notice(7, alert = false))
        // A repeated request does not answer a newer wake.
        val rows = await("repeat") { it.size == 2 }
        val shown = rows.single { it.notification.title() == "Run as root on Studio?" }
        manager.cancel(shown.tag, shown.id); await("dismissed") { it.size == 1 }
        assertFalse(publisher.cancelRequest(notice(7).target))
    }

    @Test fun aRequestRemovedWithItsPairingDoesNotCountAsDismissed() {
        post(notice(7)); await("request") { it.size == 1 }
        publisher.cancelRecord(record); await("removed") { it.isEmpty() }
        assertTrue(publisher.cancelRequest(notice(7).target))
        assertFalse(publisher.cancelRequest(notice(7).target))
    }

    @Test fun theShownRequestsOfOneMacAreKnownAlsoToAnotherPublisher() {
        post(notice(7)); post(notice(8)); await("two requests") { all -> all.count { it.tag.contains(".request.") } == 2 }
        publisher.postMissed(notice(9).target, "Studio", expired = true)
        // A new process has a new publisher and no memory of the old one.
        val next = AndroidWakeNotifications(context) { }
        assertEquals(setOf(notice(7).target.encode(), notice(8).target.encode()), next.shownRequests(record).map { it.encode() }.toSet())
        assertTrue(next.shownRequests(id(9)).isEmpty())
        assertTrue(next.cancelRequest(notice(7).target))
        await("the other request stays") { all -> all.count { it.tag.contains(".request.") } == 1 }
    }

    @Test fun theTileCountsRequestsAndNeverSaysThatNothingWaits() {
        fun text() = tileText(context, publisher.waiting())
        assertEquals(WaitingAlerts(0, false), publisher.waiting()); assertEquals("Open requests", text())
        assertEquals(WakeNotificationResult.POSTED, publisher.postGeneric(record, alert = true))
        await("generic") { it.size == 1 }
        assertEquals(WaitingAlerts(0, true), publisher.waiting()); assertEquals("Needs approval", text())
        post(notice(7)); post(notice(8))
        await("requests and summary") { it.size == 3 }
        assertEquals(WaitingAlerts(2, false), publisher.waiting()); assertEquals("2 waiting", text())
        // A missed request does not wait any more.
        publisher.cancelRecord(record); await("empty") { it.isEmpty() }
        publisher.postMissed(missed(7), "Studio", expired = true); await("missed") { it.size == 1 }
        assertEquals(WaitingAlerts(0, false), publisher.waiting())
    }

    @Test fun aClearedHintLeavesTheRequestOfTheSameMac() {
        post(notice(7)); publisher.postGeneric(record, true); await("both") { it.size == 2 }
        publisher.clearHints(record)
        assertEquals("Run as root on Studio?", await("request") { it.size == 1 }.single().notification.title())
    }

    @Test fun theSilentNoteBecomesTheGenericAlertAndTheRequestReplacesIt() {
        assertEquals(WakeNotificationResult.POSTED, publisher.postChecking(record))
        val checking = await("note") { it.size == 1 }.single().notification
        assertEquals(RequestNotificationChannel.RESULTS_ID, checking.channelId)
        assertEquals("Checking for a request from your Mac…", checking.text())
        assertEquals(WakeNotificationResult.POSTED, publisher.postGeneric(record, true))
        val generic = await("alert") { it.singleOrNull()?.notification?.channelId == RequestNotificationChannel.ID }.single().notification
        assertEquals("A Mac needs your approval", generic.title())
        post(notice(7))
        await("request") { it.singleOrNull()?.notification?.title() == "Run as root on Studio?" }
    }

    @Test fun theNewChannelsReplaceTheOldOne() {
        manager.createNotificationChannel(
            android.app.NotificationChannel("approval_requests", "Old", NotificationManager.IMPORTANCE_HIGH))
        assertTrue(AndroidNotificationSetup(context).prepare())
        assertNull(manager.getNotificationChannel("approval_requests"))
        assertEquals(NotificationManager.IMPORTANCE_HIGH, assertNotNullValue(manager.getNotificationChannel("urgent_approval_requests")).importance)
        assertTrue(assertNotNullValue(manager.getNotificationChannel("urgent_approval_requests")).shouldVibrate())
        val results = assertNotNullValue(manager.getNotificationChannel("request_results"))
        assertEquals(NotificationManager.IMPORTANCE_LOW, results.importance)
    }
    private fun <T : Any> assertNotNullValue(value: T?): T { assertNotNull(value); return value!! }

    private fun missed(request: Int) = notice(request).target
    @Test fun aMissedRequestIsSilentAndShowsNoCommand() {
        assertTrue(publisher.postMissed(missed(7), "Studio", expired = false)); await("unchecked") { it.size == 1 }; settle()
        assertTrue(publisher.postMissed(missed(7), "Studio", expired = true))
        val value = await("expired") { it.singleOrNull()?.notification?.text() == "The request expired. The command did not run." }.single().notification
        assertEquals("Missed request from Studio", value.title())
        assertEquals(RequestNotificationChannel.RESULTS_ID, value.channelId)
        assertEquals(43_200_000L, value.timeoutAfter)
        assertEquals(Notification.VISIBILITY_PRIVATE, value.visibility)
        assertEquals("Missed approval request", value.publicVersion.title()); assertEquals("Unlock to see more.", value.publicVersion.text())
        assertTrue(value.flags and Notification.FLAG_AUTO_CANCEL != 0)
    }

    @Test fun aDismissedMissedRequestIsKnownAndPairingRemovalClearsBoth() {
        val notices = AndroidMissedNotices(context, publisher)
        assertFalse(notices.wasDismissed(missed(7)))
        assertTrue(notices.post(missed(7), "Studio", false)); await("posted") { it.size == 1 }
        assertFalse(notices.wasDismissed(missed(7)))
        publisher.cancelMissed(missed(7)); await("dismissed") { it.isEmpty() }
        assertTrue("A new process also knows it", AndroidMissedNotices(context, publisher).wasDismissed(missed(7)))
        assertTrue(notices.post(missed(8), "Studio", true)); await("second") { it.size == 1 }
        notices.forgetRecord(record); publisher.cancelRecord(record); await("removed") { it.isEmpty() }
        assertFalse(notices.wasDismissed(missed(7))); assertFalse(notices.wasDismissed(missed(8)))
    }

    @Test fun aSettledJobNeverStartsAgainAndADeadlineCanMove() {
        val scope = CoroutineScope(SupervisorJob()); val work = AndroidMissedRequestWork(context, scope)
        val manager = WorkManager.getInstance(context); val name = AndroidMissedRequestWork.name(missed(9))
        fun states() = manager.getWorkInfosForUniqueWork(name).get().map { it.state }
        fun awaitStates(expected: List<WorkInfo.State>) {
            val end = SystemClock.elapsedRealtime() + 5_000
            while (states() != expected) { assertTrue("${states()}", SystemClock.elapsedRealtime() < end); SystemClock.sleep(20) }
        }
        try {
            val deadline = SystemClock.elapsedRealtime().toULong() + 600_000u
            work.schedule(missed(9), deadline); awaitStates(listOf(WorkInfo.State.ENQUEUED))
            val first = manager.getWorkInfosForUniqueWork(name).get().single().id
            work.schedule(missed(9), deadline - 60_000u); work.cancel(missed(10)); SystemClock.sleep(500)
            assertFalse(first == manager.getWorkInfosForUniqueWork(name).get().single().id)
            work.cancelRecord(record); awaitStates(listOf(WorkInfo.State.CANCELLED))
            work.schedule(missed(9), deadline); SystemClock.sleep(500); awaitStates(listOf(WorkInfo.State.CANCELLED))
        } finally { scope.cancel(); manager.cancelUniqueWork(name).result.get(); manager.pruneWork().result.get() }
    }
}
