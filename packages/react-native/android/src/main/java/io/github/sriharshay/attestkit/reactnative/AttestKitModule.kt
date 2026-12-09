package io.github.sriharshay.attestkit.reactnative

import androidx.fragment.app.FragmentActivity
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.WritableArray
import io.github.sriharshay.attestkit.AttestKitErrorCode
import io.github.sriharshay.attestkit.AttestKitException
import io.github.sriharshay.attestkit.Base64Url
import io.github.sriharshay.attestkit.Binding
import io.github.sriharshay.attestkit.KeyAttestationClient
import io.github.sriharshay.attestkit.KeyOptions
import io.github.sriharshay.attestkit.PlayIntegrityClient
import io.github.sriharshay.attestkit.UserAuthentication
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class AttestKitModule(reactContext: ReactApplicationContext) : NativeAttestKitSpec(reactContext) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val playIntegrity by lazy { PlayIntegrityClient(reactApplicationContext) }
    private val keys by lazy { KeyAttestationClient() }

    override fun getName(): String = NAME

    override fun invalidate() {
        scope.cancel()
        super.invalidate()
    }

    private fun launchPromise(promise: Promise, block: suspend () -> Any?) {
        scope.launch {
            try {
                promise.resolve(block())
            } catch (e: CancellationException) {
                throw e
            } catch (e: AttestKitException) {
                promise.reject(e.code.name, e.message, e)
            } catch (e: IllegalArgumentException) {
                promise.reject("INVALID_INPUT", e.message, e)
            } catch (e: Exception) {
                promise.reject("FAILED", e.message, e)
            }
        }
    }

    // ---- Play Integrity ----

    override fun preparePlayIntegrity(cloudProjectNumber: String, promise: Promise) = launchPromise(promise) {
        playIntegrity.prepare(cloudProjectNumber.toLong())
        null
    }

    override fun requestPlayIntegrityToken(body: String, challenge: String, promise: Promise) = launchPromise(promise) {
        playIntegrity.requestToken(body, Binding.decodeChallenge(challenge))
    }

    // ---- Key attestation ----

    override fun generateAttestedKey(
        alias: String,
        challenge: String,
        preferStrongBox: Boolean,
        userAuthTimeoutSeconds: Double,
        allowDeviceCredential: Boolean,
        promise: Promise,
    ) = launchPromise(promise) {
        val auth = if (userAuthTimeoutSeconds < 0) null else UserAuthentication(
            timeoutSeconds = userAuthTimeoutSeconds.toInt(),
            allowDeviceCredential = allowDeviceCredential,
        )
        val key = keys.generateAttestedKey(alias, Binding.decodeChallenge(challenge), KeyOptions(preferStrongBox, auth))
        val out: WritableArray = Arguments.createArray()
        key.certificateChain.forEach { out.pushString(Base64Url.encodeStandard(it)) }
        out
    }

    override fun signRequest(alias: String, body: String, challenge: String, promise: Promise) = launchPromise(promise) {
        Base64Url.encodeStandard(keys.signRequest(alias, body, Binding.decodeChallenge(challenge)))
    }

    override fun signRequestWithPrompt(
        alias: String,
        body: String,
        challenge: String,
        title: String,
        subtitle: String,
        cancelText: String,
        allowDeviceCredential: Boolean,
        promise: Promise,
    ) = launchPromise(promise) {
        val activity = reactApplicationContext.currentActivity as? FragmentActivity
            ?: throw AttestKitException(AttestKitErrorCode.ACTIVITY_UNAVAILABLE, "No foreground FragmentActivity to show the prompt")
        val info = keys.promptInfo(title, subtitle, cancelText, UserAuthentication(allowDeviceCredential = allowDeviceCredential))
        val data = Binding.clientData(body, Binding.decodeChallenge(challenge))
        Base64Url.encodeStandard(keys.signWithPrompt(activity, alias, data, info))
    }

    override fun deleteKey(alias: String, promise: Promise) = launchPromise(promise) {
        keys.deleteKey(alias)
        null
    }

    // ---- iOS-only methods ----

    private fun unsupported(promise: Promise) = promise.reject("UNSUPPORTED_PLATFORM", "This method is only available on iOS")

    override fun isAppAttestSupported(promise: Promise) = promise.resolve(false)
    override fun appAttestGenerateKey(promise: Promise) = unsupported(promise)
    override fun appAttestAttestKey(keyId: String, challenge: String, promise: Promise) = unsupported(promise)
    override fun appAttestGenerateAssertion(keyId: String, body: String, challenge: String, promise: Promise) = unsupported(promise)
    override fun createUserAuthKey(tag: String, policy: String, promise: Promise) = unsupported(promise)
    override fun signRequestWithUserAuthKey(tag: String, body: String, challenge: String, reason: String, promise: Promise) = unsupported(promise)
    override fun deleteUserAuthKey(tag: String, promise: Promise) = unsupported(promise)

    companion object {
        const val NAME = "AttestKit"
    }
}
