package com.cartercole.kith

import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.Signature
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import uniffi.kith_mobile.DeviceKeySigner
import uniffi.kith_mobile.KithException

/**
 * The device key behind a fingerprint, as the Rust core's [DeviceKeySigner]. The core
 * calls [sign] on a background thread with a message it has already checked; this shows
 * the biometric prompt on the main thread, waits for it, and signs with the key the prompt
 * unlocked (a CryptoObject: the key signs once, for this prompt only).
 *
 * [title] and [subtitle] say what the person is approving: the prompt is all they see.
 */
class BiometricSigner(
    private val activity: FragmentActivity,
    private val title: String,
    private val subtitle: String,
) : DeviceKeySigner {

    override fun sign(message: ByteArray): ByteArray {
        check(Looper.myLooper() != Looper.getMainLooper()) { "sign off the main thread" }
        val sig = try {
            Signature.getInstance("SHA256withECDSA").apply { initSign(DeviceKey.privateKey()) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw KithException.Signer("the fingerprints on this phone changed, so its Kith key is gone; join again")
        }
        val unlocked = CompletableFuture<Signature>()
        Handler(Looper.getMainLooper()).post {
            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        val s = result.cryptoObject?.signature
                        if (s == null) unlocked.completeExceptionally(IllegalStateException("no key"))
                        else unlocked.complete(s)
                    }

                    override fun onAuthenticationError(code: Int, msg: CharSequence) {
                        unlocked.completeExceptionally(IllegalStateException(msg.toString()))
                    }
                    // A fingerprint that didn't match: the prompt stays up and says so.
                },
            )
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancel")
                .setConfirmationRequired(true)
                .build()
            prompt.authenticate(info, BiometricPrompt.CryptoObject(sig))
        }
        val s = try {
            unlocked.get()
        } catch (e: ExecutionException) {
            throw KithException.Signer(e.cause?.message ?: "cancelled")
        }
        return try {
            s.update(message)
            s.sign()
        } catch (e: Exception) {
            throw KithException.Signer("signing failed: ${e.message}")
        }
    }
}
