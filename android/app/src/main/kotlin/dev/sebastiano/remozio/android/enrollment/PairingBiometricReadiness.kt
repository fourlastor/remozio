package dev.sebastiano.remozio.android.enrollment

import android.content.Context
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricManager.Authenticators
import android.provider.Settings

/** Pairing creates a key that needs a strong biometric. Without one enrolled, key creation fails before the Mac is contacted. */
internal enum class PairingBiometricReadiness { READY, NOT_ENROLLED, UNAVAILABLE }

internal fun pairingBiometricReadiness(canAuthenticate: Int): PairingBiometricReadiness = when (canAuthenticate) {
    BiometricManager.BIOMETRIC_SUCCESS -> PairingBiometricReadiness.READY
    BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> PairingBiometricReadiness.NOT_ENROLLED
    else -> PairingBiometricReadiness.UNAVAILABLE
}

internal fun Context.pairingBiometricReadiness(): PairingBiometricReadiness {
    val manager = getSystemService(BiometricManager::class.java) ?: return PairingBiometricReadiness.UNAVAILABLE
    return pairingBiometricReadiness(manager.canAuthenticate(Authenticators.BIOMETRIC_STRONG))
}

/** Opens the system screen that enrolls a strong biometric. */
internal fun biometricEnrollmentIntent(): Intent = Intent(Settings.ACTION_BIOMETRIC_ENROLL)
    .putExtra(Settings.EXTRA_BIOMETRIC_AUTHENTICATORS_ALLOWED, Authenticators.BIOMETRIC_STRONG)
