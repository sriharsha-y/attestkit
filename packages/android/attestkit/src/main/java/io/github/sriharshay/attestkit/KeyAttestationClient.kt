package io.github.sriharshay.attestkit

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * Optional rule that makes the chip refuse to sign until the user authenticates.
 * The rule is fixed when the key is created and appears in the attestation certificate,
 * so your server can check it.
 */
data class UserAuthentication(
    /** 0 = every signature needs a fresh prompt; N = any authentication in the last N seconds unlocks the key. */
    val timeoutSeconds: Int = 0,
    /** Also accept the device PIN, pattern or password (API 30+; older devices always allow it for timeouts > 0). */
    val allowDeviceCredential: Boolean = false,
    /** Stop the key working if a new biometric is enrolled. */
    val invalidateOnNewBiometric: Boolean = true,
)

data class KeyOptions(
    /** Use StrongBox when the device has it; falls back to the TEE otherwise. */
    val preferStrongBox: Boolean = true,
    /** Null (default) = the key signs silently. */
    val userAuthentication: UserAuthentication? = null,
)

/** Result of [KeyAttestationClient.generateAttestedKey]. Send [certificateChain] to your server. */
data class AttestedKey(
    val alias: String,
    /** DER certificates, leaf first. */
    val certificateChain: List<ByteArray>,
    val strongBox: Boolean,
)

/**
 * Android Key Attestation: creates EC P-256 keys inside the TEE or StrongBox, returns the
 * attestation certificate chain, and signs data with those keys.
 */
class KeyAttestationClient {
    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    /**
     * Creates (or replaces) the key [alias] with the server's [challenge] embedded in its
     * attestation certificate. Runs on the calling thread and can take a while on StrongBox:
     * call it off the main thread.
     */
    fun generateAttestedKey(alias: String, challenge: ByteArray, options: KeyOptions = KeyOptions()): AttestedKey {
        require(challenge.isNotEmpty() && challenge.size <= 128) { "Challenge must be 1-128 bytes" }
        val wantStrongBox = options.preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        val usedStrongBox = try {
            generate(alias, challenge, options, wantStrongBox)
            wantStrongBox
        } catch (e: Exception) {
            if (wantStrongBox && isStrongBoxUnavailable(e)) {
                generate(alias, challenge, options, false)
                false
            } else {
                throw AttestKitException(AttestKitErrorCode.KEY_GENERATION_FAILED, "Key generation failed", e)
            }
        }
        val chain = keyStore.getCertificateChain(alias)
            ?: throw AttestKitException(AttestKitErrorCode.KEY_GENERATION_FAILED, "No attestation chain for $alias")
        return AttestedKey(alias, chain.map { it.encoded }, usedStrongBox)
    }

    /** Signs [data] with a key that has no user-auth rule (or whose time window is still open). */
    fun sign(alias: String, data: ByteArray): ByteArray {
        val signature = signatureFor(alias)
        return try {
            signature.update(data)
            signature.sign()
        } catch (e: Exception) {
            throw AttestKitException(AttestKitErrorCode.SIGNING_FAILED, "Signing failed", e)
        }
    }

    /** Signs `body ‖ challenge` using the shared binding convention. */
    fun signRequest(alias: String, body: String, challenge: ByteArray): ByteArray = sign(alias, Binding.clientData(body, challenge))

    /**
     * Shows a BiometricPrompt and signs [data] with a key whose rule requires authentication
     * for every use. Must be called with an activity in the foreground.
     */
    suspend fun signWithPrompt(
        activity: FragmentActivity,
        alias: String,
        data: ByteArray,
        promptInfo: BiometricPrompt.PromptInfo,
    ): ByteArray {
        val signature = signatureFor(alias)
        return suspendCancellableCoroutine { cont ->
            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        try {
                            val s = result.cryptoObject?.signature ?: signature
                            s.update(data)
                            cont.resume(s.sign())
                        } catch (e: Exception) {
                            cont.resumeWithException(AttestKitException(AttestKitErrorCode.SIGNING_FAILED, "Signing failed", e))
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        val code = when (errorCode) {
                            BiometricPrompt.ERROR_USER_CANCELED, BiometricPrompt.ERROR_NEGATIVE_BUTTON, BiometricPrompt.ERROR_CANCELED ->
                                AttestKitErrorCode.USER_CANCELLED
                            else -> AttestKitErrorCode.USER_AUTH_FAILED
                        }
                        cont.resumeWithException(AttestKitException(code, errString.toString()))
                    }
                },
            )
            activity.runOnUiThread { prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(signature)) }
            cont.invokeOnCancellation { activity.runOnUiThread { prompt.cancelAuthentication() } }
        }
    }

    fun hasKey(alias: String): Boolean = keyStore.containsAlias(alias)

    fun deleteKey(alias: String) {
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
    }

    /** An initialised [Signature] for [alias], e.g. to wrap in your own BiometricPrompt.CryptoObject. */
    fun signatureFor(alias: String): Signature {
        val key = keyStore.getKey(alias, null) as? PrivateKey
            ?: throw AttestKitException(AttestKitErrorCode.KEY_NOT_FOUND, "No key named $alias")
        return try {
            Signature.getInstance("SHA256withECDSA").apply { initSign(key) }
        } catch (e: android.security.keystore.UserNotAuthenticatedException) {
            throw AttestKitException(AttestKitErrorCode.USER_AUTH_REQUIRED, "User must authenticate before using $alias", e)
        } catch (e: android.security.keystore.KeyPermanentlyInvalidatedException) {
            throw AttestKitException(AttestKitErrorCode.KEY_NOT_FOUND, "Key $alias was invalidated (biometrics changed)", e)
        }
    }

    private fun generate(alias: String, challenge: ByteArray, options: KeyOptions, strongBox: Boolean) {
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)

        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) builder.setIsStrongBoxBacked(true)

        options.userAuthentication?.let { auth ->
            builder.setUserAuthenticationRequired(true)
            builder.setInvalidatedByBiometricEnrollment(auth.invalidateOnNewBiometric)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val types = if (auth.allowDeviceCredential) {
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                } else {
                    KeyProperties.AUTH_BIOMETRIC_STRONG
                }
                builder.setUserAuthenticationParameters(auth.timeoutSeconds, types)
            } else {
                // -1 means "every use"; this API predates per-type control.
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(if (auth.timeoutSeconds == 0) -1 else auth.timeoutSeconds)
            }
        }

        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        generator.initialize(builder.build())
        generator.generateKeyPair()
    }

    private fun isStrongBoxUnavailable(e: Throwable): Boolean {
        var t: Throwable? = e
        while (t != null) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && t is StrongBoxUnavailableException) return true
            t = t.cause
        }
        return false
    }

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
    }
}
