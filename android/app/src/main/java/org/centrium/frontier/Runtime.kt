package org.centrium.frontier

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.io.File
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext

internal class Installation(val wallet: Wallet, val hardware: Hardware) {
    companion object {
        val changes = MutableStateFlow(0L)
        private var loaded: Installation? = null

        private fun home(context: Context) = File(context.noBackupFilesDir, "frontier-v1")

        @Synchronized fun open(context: Context): Installation? {
            loaded?.let { return it }
            val dir = home(context)
            if (!File(dir, "identity.cfj").exists()) {
                check(!dir.exists() || requireNotNull(dir.list()).none { it.endsWith(".cfj") }) {
                    "Account record missing. Existing files preserved"
                }
                return null
            }
            val device = AndroidDevice.load()
            val disk = device.journal(dir)
            val identity = Identity.load(disk, device)
            val app = context.applicationContext
            val wallet = Wallet(identity, disk, device, Inspector::log) { SyncWorker.enqueue(app) }
            return Installation(wallet, device.hardware()).also { loaded = it }
        }

        @Synchronized fun create(context: Context, address: String, localOnly: Boolean): Installation {
            require(open(context) == null)
            val rpc = Rpc(address, Inspector::log)
            val tip = if (localOnly) Tip(1, 0, 1000) else rpc.tip()
            val challenge = if (localOnly) null else try {
                rpc.challenge()
            } catch (e: Exception) {
                Inspector.error("Attestation challenge", e)
                null
            }
            val device = timed(Inspector::log, "KEY", "Creating Android keys") {
                AndroidDevice.provision(context, challenge, Inspector::log)
            }
            val proof = challenge?.let {
                try {
                    device.attest(rpc, it).also { level -> Inspector.log("ATTEST", "RPC verified $level at creation") }
                } catch (e: Exception) {
                    Inspector.error("Attestation unconfirmed", e)
                    null
                }
            }
            if (proof == null) Inspector.log("ATTEST", "No independent verification")
            Identity.create(device.journal(home(context)), device, tip, address, proof, Inspector::log)
            return requireNotNull(open(context))
        }
    }
}

/** A network constraint only starts the attempt. Success still requires observing the L1 edges. */
class SyncWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        try {
            val wallet = Installation.open(applicationContext)?.wallet ?: return@withContext Result.success()
            Inspector.log("SYNC", "Online · attempt ${runAttemptCount + 1}")
            val again = wallet.sync()
            Inspector.log("SYNC", if (again) "Waiting for a block" else "Sync complete")
            if (again) Result.retry() else Result.success()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Inspector.error("Background submission", e)
            Result.retry()
        } finally {
            Installation.changes.update { it + 1 }
        }
    }

    companion object {
        fun enqueue(context: Context) {
            val request = OneTimeWorkRequestBuilder<SyncWorker>()
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 10, TimeUnit.SECONDS).build()
            WorkManager.getInstance(context.applicationContext)
                .enqueueUniqueWork("frontier-v1-settle", ExistingWorkPolicy.APPEND_OR_REPLACE, request)
            Inspector.log("SYNC", "Submission queued in WorkManager")
        }
    }
}
