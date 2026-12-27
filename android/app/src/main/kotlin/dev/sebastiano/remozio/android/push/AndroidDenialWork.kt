package dev.sebastiano.remozio.android.push

import android.content.Context
import androidx.core.content.edit
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import dev.sebastiano.remozio.android.RemozioApplication
import dev.sebastiano.remozio.android.requests.CommandNotificationTarget
import dev.sebastiano.remozio.android.requests.DenialRecord
import dev.sebastiano.remozio.android.requests.DenialStore

/**
 * One job for each denial. It keeps the process working after the approval sheet closed, and starts it again when it ended.
 * It needs no network constraint: the Mac can be on a network without internet access, and a failure must be shown anyway.
 */
internal object AndroidDenialWork {
    const val TARGET = "target"

    fun schedule(context: Context, target: CommandNotificationTarget) {
        val request = OneTimeWorkRequestBuilder<DenialWorker>()
            .setInputData(workDataOf(TARGET to target.encode()))
            .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST).build()
        WorkManager.getInstance(context.applicationContext)
            .enqueueUniqueWork("remozio.denial." + target.encode(), ExistingWorkPolicy.KEEP, request)
    }
}

/** Waits for the application's own delivery. When Android stops this job early, WorkManager runs it again. */
class DenialWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result {
        val target = CommandNotificationTarget.decode(inputData.getString(AndroidDenialWork.TARGET)) ?: return Result.failure()
        (applicationContext as RemozioApplication).denials.deliver(target)
        return Result.success()
    }
}

/** Request identities and times only. The file is private to the app and is not backed up. */
internal class AndroidDenialStore(context: Context) : DenialStore {
    private val file by lazy { context.applicationContext.getSharedPreferences("pending-denials-v1", Context.MODE_PRIVATE) }

    override fun load() = file.all.mapNotNull { (target, value) -> (value as? String)?.let { DenialRecord.decode(target, it) } }
    override fun save(record: DenialRecord) = file.edit(commit = true) { putString(record.target.encode(), record.encode()) }
    override fun remove(target: CommandNotificationTarget) = file.edit(commit = true) { remove(target.encode()) }
}
