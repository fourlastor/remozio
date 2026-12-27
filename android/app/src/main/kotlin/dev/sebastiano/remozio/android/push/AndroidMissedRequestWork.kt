package dev.sebastiano.remozio.android.push

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import androidx.core.content.edit
import androidx.work.*
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.RemozioApplication
import dev.sebastiano.remozio.android.requests.CommandNotificationTarget
import dev.sebastiano.remozio.android.requests.MissedRequestCheck
import dev.sebastiano.remozio.android.requests.MissedRequestJobs
import dev.sebastiano.remozio.android.requests.MissedRequestNotices
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * One WorkManager job for each request. It survives a stopped process and stores no command.
 * WorkManager keeps finished and cancelled jobs for at least a day, which outlives every request.
 */
internal class AndroidMissedRequestWork(context: Context, private val scope: CoroutineScope) : MissedRequestJobs {
    private val app = context.applicationContext
    private val manager by lazy { WorkManager.getInstance(app) }
    private val ordered = Dispatchers.IO.limitedParallelism(1)

    override fun schedule(target: CommandNotificationTarget, deadline: ULong) = run {
        val name = name(target)
        val known = manager.getWorkInfosForUniqueWork(name).get(TIMEOUT_SECONDS, TimeUnit.SECONDS)
        if (known.any { it.state.isFinished || it.state == WorkInfo.State.RUNNING }) return@run
        val now = SystemClock.elapsedRealtime().toULong()
        val wait = (if (deadline > now) deadline - now else 0uL).coerceAtMost(MAXIMUM_WAIT_MILLIS).toLong()
        val request = OneTimeWorkRequestBuilder<MissedRequestWorker>()
            .setInputData(workDataOf(TARGET to target.encode(), DEADLINE to (now.toLong() + wait), BOOT to bootCount(app)))
            // The Mac's own deadline is never later than the phone's.
            .setInitialDelay(wait + MARGIN_MILLIS, TimeUnit.MILLISECONDS)
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, BACKOFF_SECONDS, TimeUnit.SECONDS)
            .addTag(recordTag(target.recordID)).build()
        manager.enqueueUniqueWork(name, ExistingWorkPolicy.REPLACE, request).result.get(TIMEOUT_SECONDS, TimeUnit.SECONDS)
    }

    override fun cancel(target: CommandNotificationTarget) = run {
        manager.cancelUniqueWork(name(target)).result.get(TIMEOUT_SECONDS, TimeUnit.SECONDS)
    }

    override fun cancelRecord(recordID: CborValue.Bytes) = run {
        manager.cancelAllWorkByTag(recordTag(recordID)).result.get(TIMEOUT_SECONDS, TimeUnit.SECONDS)
    }

    private fun run(action: () -> Unit) {
        scope.launch(ordered) {
            try { action() } catch (failure: Exception) { Log.w("RemozioRequests", "Missed request job was not updated", failure) }
        }
    }

    companion object {
        const val TARGET = "target"
        const val DEADLINE = "deadline"
        const val BOOT = "boot"
        /** With this backoff, the last attempt runs about one hour after the deadline. */
        const val MAXIMUM_ATTEMPTS = 8
        private const val BACKOFF_SECONDS = 30L
        private const val MARGIN_MILLIS = 1_000L
        private const val MAXIMUM_WAIT_MILLIS = 86_400_000uL
        private const val TIMEOUT_SECONDS = 10L
        fun name(target: CommandNotificationTarget) = "remozio.missed." + target.encode()
        private fun recordTag(recordID: CborValue.Bytes) = "remozio.missed.record." +
            recordID.copyBytes().joinToString("") { "%02x".format(it.toInt() and 255) }
        fun bootCount(context: Context) = try { Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT) }
            catch (_: Settings.SettingNotFoundException) { -1 }
    }
}

/** Asks the Mac what happened to a request after its deadline. */
class MissedRequestWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result {
        val target = CommandNotificationTarget.decode(inputData.getString(AndroidMissedRequestWork.TARGET)) ?: return Result.failure()
        // WorkManager follows the wall clock. A changed clock must not end a request early.
        if (inputData.getInt(AndroidMissedRequestWork.BOOT, -1) == AndroidMissedRequestWork.bootCount(applicationContext)) {
            val early = inputData.getLong(AndroidMissedRequestWork.DEADLINE, 0) - SystemClock.elapsedRealtime()
            if (early > MAXIMUM_EARLY_MILLIS) return Result.retry()
            if (early > 0) delay(early)
        }
        val last = runAttemptCount + 1 >= AndroidMissedRequestWork.MAXIMUM_ATTEMPTS
        return when ((applicationContext as RemozioApplication).missedRequests.check(target, last)) {
            MissedRequestCheck.DONE -> Result.success()
            MissedRequestCheck.RETRY -> Result.retry()
        }
    }
    private companion object { const val MAXIMUM_EARLY_MILLIS = 480_000L }
}

/** A small file remembers which notices were posted, because a later attempt can run in a new process. */
internal class AndroidMissedNotices(context: Context, private val publisher: AndroidWakeNotifications) : MissedRequestNotices {
    private val posted by lazy { context.applicationContext.getSharedPreferences("missed-requests-v1", Context.MODE_PRIVATE) }

    override fun post(target: CommandNotificationTarget, mac: String, expired: Boolean): Boolean {
        val shown = publisher.postMissed(target, mac, expired)
        if (shown) posted.edit(commit = true) { putBoolean(target.encode(), true) }
        return shown
    }
    override fun wasDismissed(target: CommandNotificationTarget) =
        posted.contains(target.encode()) && !publisher.isMissedShown(target)
    override fun remove(target: CommandNotificationTarget) { publisher.cancelMissed(target); finished(target) }
    override fun finished(target: CommandNotificationTarget) { posted.edit { remove(target.encode()) } }
    override fun forgetRecord(recordID: CborValue.Bytes) = posted.edit {
        posted.all.keys.filter { CommandNotificationTarget.decode(it)?.recordID?.equals(recordID) != false }.forEach(::remove)
    }
}
