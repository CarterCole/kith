package com.cartercole.kith

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec

/**
 * This phone's Kith device key: P-256, made in StrongBox when the phone has one and in the
 * TEE otherwise, never exportable. Every signature needs a Class 3 (strong) biometric, and
 * enrolling a new fingerprint destroys the key, so a key that signed was unlocked by a
 * fingerprint that was enrolled when it was made. That per-use activation factor is what
 * lets the device join at AAL 3 (spec §1.3.3).
 */
object DeviceKey {
    private const val STORE = "AndroidKeyStore"
    const val ALIAS = "kith-device"

    private fun keyStore(): KeyStore = KeyStore.getInstance(STORE).apply { load(null) }

    fun exists(): Boolean = keyStore().containsAlias(ALIAS)

    /** Make the key, replacing any old one. Returns where it lives. */
    fun generate(): Where {
        delete()
        return try {
            make(strongBox = true)
            Where.STRONGBOX
        } catch (e: StrongBoxUnavailableException) {
            make(strongBox = false)
            Where.TEE
        }
    }

    private fun make(strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            // 0 seconds: every signature needs its own biometric.
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE).apply {
            initialize(spec)
            generateKeyPair()
        }
    }

    fun delete() {
        val ks = keyStore()
        if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
    }

    fun privateKey(): PrivateKey = keyStore().getKey(ALIAS, null) as PrivateKey

    /** SubjectPublicKeyInfo DER, which `deviceKeyId` turns into a `did:key`. */
    fun publicKeyDer(): ByteArray = keyStore().getCertificate(ALIAS).publicKey.encoded

    /** Where the key lives, as the key store reports it. */
    fun where(): Where {
        val info = KeyFactory.getInstance(privateKey().algorithm, STORE)
            .getKeySpec(privateKey(), KeyInfo::class.java)
        return when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> Where.STRONGBOX
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> Where.TEE
            else -> Where.SOFTWARE
        }
    }

    enum class Where(val label: String) {
        STRONGBOX("StrongBox"),
        TEE("Trusted Execution Environment"),
        SOFTWARE("software"),
    }
}
