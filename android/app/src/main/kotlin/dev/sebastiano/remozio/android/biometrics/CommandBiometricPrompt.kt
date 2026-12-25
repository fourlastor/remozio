package dev.sebastiano.remozio.android.biometrics

import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import androidx.activity.ComponentActivity
import androidx.annotation.MainThread
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.lifecycleScope
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.requests.CommandPromptContext
import dev.remozio.protocol.ApprovalMessage
import java.security.Signature
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal sealed interface CommandBiometricResult {
    data class Signed(val message: ApprovalMessage) : CommandBiometricResult
    data object Cancelled : CommandBiometricResult
    data class RecoveryRequired(val reason: BiometricRecoveryReason) : CommandBiometricResult
    data object Unavailable : CommandBiometricResult
    data class Failed(val failure: CommandBiometricFailure) : CommandBiometricResult
}

internal enum class CommandBiometricFailure { NOT_ENROLLED, LOCKOUT, PERMANENT_LOCKOUT, UNAVAILABLE }

internal fun commandBiometricError(code: Int): CommandBiometricResult = when (code) {
    BiometricPrompt.BIOMETRIC_ERROR_CANCELED, BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED -> CommandBiometricResult.Cancelled
    BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS -> CommandBiometricResult.Failed(CommandBiometricFailure.NOT_ENROLLED)
    BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT -> CommandBiometricResult.Failed(CommandBiometricFailure.LOCKOUT)
    BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT -> CommandBiometricResult.Failed(CommandBiometricFailure.PERMANENT_LOCKOUT)
    else -> CommandBiometricResult.Failed(CommandBiometricFailure.UNAVAILABLE)
}

/** Owns the supplied identity. Close on request replacement or enrollment change, including Compose disposal. */
@MainThread
internal class CommandBiometricPrompt(
    private val activity: ComponentActivity,
    private val identity: AndroidCommandBiometrics,
    private val request: CommandPromptContext,
) : DefaultLifecycleObserver, AutoCloseable {
    private var closed = false
    private var token: Any? = null
    private var operation: CommandBiometricOperation? = null
    private var signal: CancellationSignal? = null
    private var monitor: Job? = null
    private var callback: ((CommandBiometricResult) -> Unit)? = null

    init { activity.lifecycle.addObserver(this) }

    /** Invoke from the execute control beside this identity's authenticated command capture. */
    fun authenticate(onResult: (CommandBiometricResult) -> Unit) {
        if (closed || token != null || !activity.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            onResult(CommandBiometricResult.Unavailable)
            return
        }
        val attempt = try { identity.beginAttempt().also { token = it } }
            catch (_: Exception) { onResult(CommandBiometricResult.Unavailable); return }
        callback = onResult
        activity.lifecycleScope.launch {
            val prepared = try { withContext(Dispatchers.IO) { identity.prepare(attempt) } }
                catch (cancelled: CancellationException) { finish(attempt, CommandBiometricResult.Cancelled); throw cancelled }
                catch (failure: BiometricRecoveryRequired) {
                    finish(attempt, CommandBiometricResult.RecoveryRequired(failure.reason)); return@launch
                }
                catch (_: Exception) { finish(attempt, CommandBiometricResult.Unavailable); return@launch }
            if (token !== attempt) { prepared.close(); return@launch }
            operation = prepared
            try {
                val cancellation = CancellationSignal().also { signal = it }
                val prompt = BiometricPrompt.Builder(activity)
                    .setTitle(activity.getString(R.string.command_biometric_title))
                    .setSubtitle(request.host)
                    .setDescription(request.command ?: activity.getString(R.string.approval_biometric_description_fallback))
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setNegativeButton(activity.getString(R.string.command_biometric_cancel), activity.mainExecutor) { _, _ ->
                        finish(attempt, CommandBiometricResult.Cancelled)
                    }.build()
                prompt.authenticate(BiometricPrompt.CryptoObject(prepared.signature), cancellation, activity.mainExecutor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            val outcome = commandBiometricSuccess(attempt, token,
                                activity.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED), result.authenticationType,
                                { result.cryptoObject?.signature }, prepared::complete) ?: return
                            finish(attempt, outcome)
                        }
                        override fun onAuthenticationError(code: Int, message: CharSequence) {
                            finish(attempt, commandBiometricError(code))
                        }
                    })
                monitor = activity.lifecycleScope.launch {
                    while (token === attempt) {
                        if (!identity.available()) { finish(attempt, CommandBiometricResult.Unavailable); break }
                        delay(250)
                    }
                }
            } catch (_: Exception) { finish(attempt, CommandBiometricResult.Unavailable) }
        }
    }

    private fun finish(attempt: Any, result: CommandBiometricResult) {
        if (token !== attempt) return
        token = null
        val notify = callback
        callback = null
        monitor?.cancel(); monitor = null
        signal?.cancel(); signal = null
        operation?.close(); operation = null
        identity.cancelAttempt(attempt)
        notify?.invoke(result)
    }

    fun cancel() { token?.let { finish(it, CommandBiometricResult.Cancelled) } }
    override fun onStop(owner: LifecycleOwner) { cancel() }
    override fun onDestroy(owner: LifecycleOwner) { close() }
    override fun close() {
        if (closed) return
        closed = true
        cancel()
        identity.close()
        activity.lifecycle.removeObserver(this)
    }
}

/** Ignore a stale callback before reading its signature or invoking the signer. */
internal fun commandBiometricSuccess(
    attempt: Any,
    activeAttempt: Any?,
    started: Boolean,
    authenticationType: Int,
    signature: () -> Signature?,
    complete: (Signature) -> ApprovalMessage,
): CommandBiometricResult? {
    if (activeAttempt !== attempt) return null
    if (!started || authenticationType != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC) {
        return CommandBiometricResult.Unavailable
    }
    return try {
        CommandBiometricResult.Signed(complete(checkNotNull(signature())))
    } catch (failure: BiometricRecoveryRequired) {
        CommandBiometricResult.RecoveryRequired(failure.reason)
    } catch (_: Exception) {
        CommandBiometricResult.Unavailable
    }
}
