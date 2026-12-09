package io.github.sriharshay.attestkit

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.KeyInfo
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Optional rule that makes the chip refuse to sign until the user authenticates.
 * The rule is fixed when the key is created and appears in the attestation certificate,
 * so your server can check it.
 */
data class UserAuthentication(
    /** 0 = every signature needs a fresh prompt; N = any authentication in the last N seconds unlocks the key. */
    val timeoutSeconds: Int = 0,
    /**
     * Also accept the device PIN, pattern or password. Every-use keys honour it on API 30+ only;
     * time-window keys accept it on every version (older devices allow it for timeouts > 0 regardless).
     */
    val allowDeviceCredential: Boolean = false,
    /**
     * Stop the key working if a new biometric is enrolled. Android applies this only to every-use
     * keys ([timeoutSeconds] = 0); time-window keys keep working after enrollment changes.
     */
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
    private val keyStore: KeyStore = try {
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    } catch (e: Exception) {
        throw AttestKitException(AttestKitErrorCode.KEY_GENERATION_FAILED, "Android Keystore is unavailable", e)
    }

    /**
     * Creates (or replaces) the key [alias] with the server's [challenge] embedded in its
     * attestation certificate. Runs on the calling thread and can take a while on StrongBox:
     * call it off the main thread.
     */
    fun generateAttestedKey(alias: String, challenge: ByteArray, options: KeyOptions = KeyOptions()): AttestedKey {
        if (challenge.isEmpty() || challenge.size > 128) {
            throw AttestKitException(AttestKitErrorCode.INVALID_INPUT, "Challenge must be 1-128 bytes")
        }
        val wantStrongBox = options.preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        val usedStrongBox = try {
            generate(alias, challenge, options, wantStrongBox)
            wantStrongBox
        } catch (e: Exception) {
            if (!wantStrongBox) throw AttestKitException(AttestKitErrorCode.KEY_GENERATION_FAILED, generationFailure(e), e)
            // Some devices report StrongBox problems without StrongBoxUnavailableException, so retry in the TEE on any failure.
            try {
                generate(alias, challenge, options, false)
                false
            } catch (e2: Exception) {
                e2.addSuppressed(e)
                throw AttestKitException(AttestKitErrorCode.KEY_GENERATION_FAILED, generationFailure(e2), e2)
            }
        }
        val chain = keyStore.getCertificateChain(alias)
            ?: throw AttestKitException(AttestKitErrorCode.KEY_GENERATION_FAILED, "No attestation chain for $alias")
        return AttestedKey(alias, chain.map { it.encoded }, usedStrongBox)
    }

    /** Signs [data] with a key that has no user-auth rule (or whose time window is still open). */
    fun sign(alias: String, data: ByteArray): ByteArray {
        if (needsPerUseAuth(alias)) {
            throw AttestKitException(AttestKitErrorCode.USER_AUTH_REQUIRED, "Key $alias needs a prompt for every use; call signWithPrompt")
        }
        return signBytes(signatureFor(alias), data)
    }

    /** Signs `body ‖ challenge` using the shared binding convention. */
    fun signRequest(alias: String, body: String, challenge: ByteArray): ByteArray = sign(alias, Binding.clientData(body, challenge))

    /**
     * Shows a BiometricPrompt and signs [data] with a key that has a user-authentication rule.
     *
     * - Every-use keys (timeout 0): the prompt is tied to this exact signature (CryptoObject).
     * - Time-window keys (timeout N): the prompt runs only if the window has expired, then signs.
     *
     * [promptInfo] must be compatible with the key's rule; see [promptInfo]. Must be called while
     * [activity] is resumed. Overlapping calls (for example a double tap) run one after another.
     */
    suspend fun signWithPrompt(
        activity: FragmentActivity,
        alias: String,
        data: ByteArray,
        promptInfo: BiometricPrompt.PromptInfo,
    ): ByteArray = promptLock.withLock { signWithPromptLocked(activity, alias, data, promptInfo) }

    private suspend fun signWithPromptLocked(
        activity: FragmentActivity,
        alias: String,
        data: ByteArray,
        promptInfo: BiometricPrompt.PromptInfo,
    ): ByteArray = withContext(Dispatchers.Main.immediate) {
        if (!activity.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            throw AttestKitException(AttestKitErrorCode.ACTIVITY_UNAVAILABLE, "Activity is not in the foreground")
        }
        val signature = try {
            signatureFor(alias)
        } catch (e: AttestKitException) {
            if (e.code != AttestKitErrorCode.USER_AUTH_REQUIRED) throw e
            null // time-window key whose window has expired
        }
        if (signature != null && !needsPerUseAuth(alias)) {
            // Window still open (or no rule): sign without prompting.
            return@withContext signBytes(signature, data)
        }
        val result = authenticate(activity, promptInfo, signature?.let { BiometricPrompt.CryptoObject(it) })
        val s = result.cryptoObject?.signature ?: try {
            signatureFor(alias)
        } catch (e: AttestKitException) {
            // Below Android 11 a time-window prompt may accept a weak biometric (see promptInfo),
            // which the Keystore doesn't count as authentication.
            if (e.code != AttestKitErrorCode.USER_AUTH_REQUIRED) throw e
            throw AttestKitException(AttestKitErrorCode.USER_AUTH_FAILED, "Authentication did not unlock $alias; use the device credential or a strong biometric", e)
        }
        signBytes(s, data)
    }

    /** Builds prompt options that match a key created with [auth]. */
    fun promptInfo(title: String, subtitle: String?, cancelText: String, auth: UserAuthentication): BiometricPrompt.PromptInfo {
        val b = BiometricPrompt.PromptInfo.Builder().setTitle(title)
        if (!subtitle.isNullOrEmpty()) b.setSubtitle(subtitle)
        val sdk = Build.VERSION.SDK_INT
        when {
            // Android 11+: the PIN works for both every-use (CryptoObject) and time-window keys.
            auth.allowDeviceCredential && sdk >= Build.VERSION_CODES.R ->
                b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            // Below Android 11, BIOMETRIC_STRONG | DEVICE_CREDENTIAL is unsupported, but a time-window
            // key (no CryptoObject) is unlocked by the lock-screen credential, so offer it with the only
            // supported combination. Every-use keys need a CryptoObject, which needs biometrics here.
            auth.allowDeviceCredential && auth.timeoutSeconds > 0 ->
                b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            else ->
                b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG).setNegativeButtonText(cancelText)
        }
        return b.build()
    }

    /**
     * Like [promptInfo], but reads whether [alias] is an every-use or time-window key from the key itself,
     * for callers (such as the React Native and Flutter wrappers) that don't keep the creation options.
     */
    fun promptInfoForKey(alias: String, title: String, subtitle: String?, cancelText: String, allowDeviceCredential: Boolean): BiometricPrompt.PromptInfo {
        // Any positive timeout selects the time-window prompt; the exact value doesn't matter here.
        val timeout = if (needsPerUseAuth(alias)) 0 else 1
        return promptInfo(title, subtitle, cancelText, UserAuthentication(timeoutSeconds = timeout, allowDeviceCredential = allowDeviceCredential))
    }

    private fun needsPerUseAuth(alias: String): Boolean {
        val key = privateKey(alias)
        return try {
            val info = KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java)
            // 0 (setUserAuthenticationParameters) or -1 (legacy API) both mean "every use".
            info.isUserAuthenticationRequired && info.userAuthenticationValidityDurationSeconds <= 0
        } catch (e: Exception) {
            false
        }
    }

    private fun signBytes(signature: Signature, data: ByteArray): ByteArray = try {
        signature.update(data)
        signature.sign()
    } catch (e: Exception) {
        throw AttestKitException(AttestKitErrorCode.SIGNING_FAILED, "Signing failed", e)
    }

    private suspend fun authenticate(
        activity: FragmentActivity,
        promptInfo: BiometricPrompt.PromptInfo,
        crypto: BiometricPrompt.CryptoObject?,
    ): BiometricPrompt.AuthenticationResult {
        // Runs on the main thread (signWithPrompt switches to it), as BiometricPrompt and lifecycle calls require.
        var destroyed: (() -> Unit)? = null
        val observer = LifecycleEventObserver { _, event ->
            // BiometricPrompt drops its result when the activity goes away for good (not for a rotation,
            // where it re-delivers to the new activity), so end the call here; otherwise it, and every
            // prompt queued behind promptLock, would wait forever. Known gap: after a rotation only the
            // original activity is watched, so the replacement closing for good still loses the call.
            if (event == Lifecycle.Event.ON_DESTROY && !activity.isChangingConfigurations) destroyed?.invoke()
        }
        activity.lifecycle.addObserver(observer)
        try {
            return awaitPrompt(activity, promptInfo, crypto) { onDestroyed -> destroyed = onDestroyed }
        } finally {
            activity.lifecycle.removeObserver(observer)
        }
    }

    private suspend fun awaitPrompt(
        activity: FragmentActivity,
        promptInfo: BiometricPrompt.PromptInfo,
        crypto: BiometricPrompt.CryptoObject?,
        registerOnDestroyed: (() -> Unit) -> Unit,
    ): BiometricPrompt.AuthenticationResult = suspendCancellableCoroutine { cont ->
        registerOnDestroyed {
            if (cont.isActive) {
                cont.resumeWithException(AttestKitException(AttestKitErrorCode.ACTIVITY_UNAVAILABLE, "The activity was closed while the prompt was showing"))
            }
        }
        // A prompt that just finished removes its fragment in a transaction queued after its result
        // callback. Run that removal now: otherwise this prompt attaches to the dying fragment, whose
        // removal then drops this prompt's result (biometric 1.1.0, BiometricFragment.dismiss()).
        try {
            activity.supportFragmentManager.executePendingTransactions()
        } catch (e: IllegalStateException) {
            cont.resumeWithException(AttestKitException(AttestKitErrorCode.USER_AUTH_FAILED, "The prompt could not start: ${e.message}", e))
            return@suspendCancellableCoroutine
        }
        val prompt = BiometricPrompt(
            activity,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (cont.isActive) cont.resume(result)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    val code = when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED, BiometricPrompt.ERROR_NEGATIVE_BUTTON -> AttestKitErrorCode.USER_CANCELLED
                        else -> AttestKitErrorCode.USER_AUTH_FAILED
                    }
                    if (cont.isActive) cont.resumeWithException(AttestKitException(code, errString.toString()))
                }
            },
        )
        try {
            if (crypto != null) prompt.authenticate(promptInfo, crypto) else prompt.authenticate(promptInfo)
        } catch (e: IllegalArgumentException) {
            // promptInfo doesn't match the key's rule (see promptInfo()), or the authenticators are unsupported.
            cont.resumeWithException(AttestKitException(AttestKitErrorCode.USER_AUTH_FAILED, "Prompt options don't fit this key: ${e.message}", e))
            return@suspendCancellableCoroutine
        }
        cont.invokeOnCancellation { activity.runOnUiThread { prompt.cancelAuthentication() } }
    }

    /** Keeps the platform's reason (for example no enrolled biometric) in the message the wrappers pass on. */
    private fun generationFailure(e: Exception): String =
        "Key generation failed: ${e.javaClass.simpleName}${e.message?.let { ": $it" } ?: ""}"

    fun hasKey(alias: String): Boolean = keyStore.containsAlias(alias)

    fun deleteKey(alias: String) {
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
    }

    /** An initialised [Signature] for [alias], e.g. to wrap in your own BiometricPrompt.CryptoObject. */
    fun signatureFor(alias: String): Signature {
        val key = privateKey(alias)
        return try {
            Signature.getInstance("SHA256withECDSA").apply { initSign(key) }
        } catch (e: android.security.keystore.UserNotAuthenticatedException) {
            throw AttestKitException(AttestKitErrorCode.USER_AUTH_REQUIRED, "User must authenticate before using $alias", e)
        } catch (e: android.security.keystore.KeyPermanentlyInvalidatedException) {
            throw AttestKitException(AttestKitErrorCode.KEY_INVALIDATED, "Key $alias was invalidated (for example, biometrics changed)", e)
        } catch (e: Exception) {
            throw AttestKitException(AttestKitErrorCode.SIGNING_FAILED, "Could not initialise signing with $alias", e)
        }
    }

    private fun privateKey(alias: String): PrivateKey {
        val key = try {
            keyStore.getKey(alias, null)
        } catch (e: java.security.UnrecoverableKeyException) {
            throw AttestKitException(AttestKitErrorCode.KEY_INVALIDATED, "Key $alias can't be loaded", e)
        } catch (e: Exception) {
            throw AttestKitException(AttestKitErrorCode.KEY_NOT_FOUND, "Key $alias can't be read", e)
        }
        return key as? PrivateKey ?: throw AttestKitException(AttestKitErrorCode.KEY_NOT_FOUND, "No key named $alias")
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


    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"

        /**
         * BiometricPrompt keeps one callback per activity: a second prompt started while one is showing
         * takes over the first one's result (and its CryptoObject) and leaves the first caller waiting
         * forever. Process-wide, so separate client instances can't overlap either.
         */
        private val promptLock = Mutex()
    }
}
