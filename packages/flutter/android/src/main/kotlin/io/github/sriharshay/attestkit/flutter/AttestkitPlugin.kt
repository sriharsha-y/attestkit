package io.github.sriharshay.attestkit.flutter

import android.app.Activity
import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.fragment.app.FragmentActivity
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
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

class AttestkitPlugin : FlutterPlugin, MethodChannel.MethodCallHandler, ActivityAware {
    private lateinit var channel: MethodChannel
    private lateinit var context: Context
    private var activity: Activity? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val main = Handler(Looper.getMainLooper())
    private val playIntegrity by lazy { PlayIntegrityClient(context) }
    private val keys by lazy { KeyAttestationClient() }

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        context = binding.applicationContext
        channel = MethodChannel(binding.binaryMessenger, "io.github.sriharshay.attestkit")
        channel.setMethodCallHandler(this)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
        scope.cancel()
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) { activity = binding.activity }
    override fun onDetachedFromActivityForConfigChanges() { activity = null }
    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) { activity = binding.activity }
    override fun onDetachedFromActivity() { activity = null }

    private fun respond(result: MethodChannel.Result, block: suspend () -> Any?) {
        scope.launch {
            try {
                val value = block()
                main.post { result.success(value) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: AttestKitException) {
                main.post { result.error(e.code.name, e.message, null) }
            } catch (e: IllegalArgumentException) {
                main.post { result.error("INVALID_INPUT", e.message, null) }
            } catch (e: Exception) {
                main.post { result.error("FAILED", e.message, null) }
            }
        }
    }

    private fun MethodCall.str(name: String): String =
        argument<String>(name) ?: throw IllegalArgumentException("Missing argument: $name")

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "preparePlayIntegrity" -> respond(result) {
                playIntegrity.prepare(call.str("cloudProjectNumber").toLong())
                null
            }
            "requestPlayIntegrityToken" -> respond(result) {
                playIntegrity.requestToken(call.str("body"), Binding.decodeChallenge(call.str("challenge")))
            }
            "generateAttestedKey" -> respond(result) {
                val timeout = call.argument<Int>("userAuthTimeoutSeconds") ?: -1
                val auth = if (timeout < 0) null else UserAuthentication(
                    timeoutSeconds = timeout,
                    allowDeviceCredential = call.argument<Boolean>("allowDeviceCredential") ?: false,
                )
                val key = keys.generateAttestedKey(
                    call.str("alias"),
                    Binding.decodeChallenge(call.str("challenge")),
                    KeyOptions(call.argument<Boolean>("preferStrongBox") ?: true, auth),
                )
                key.certificateChain.map { Base64Url.encodeStandard(it) }
            }
            "signRequest" -> respond(result) {
                Base64Url.encodeStandard(keys.signRequest(call.str("alias"), call.str("body"), Binding.decodeChallenge(call.str("challenge"))))
            }
            "signRequestWithPrompt" -> respond(result) {
                val fa = activity as? FragmentActivity
                    ?: throw AttestKitException(
                        AttestKitErrorCode.ACTIVITY_UNAVAILABLE,
                        "No foreground activity, or MainActivity doesn't extend FlutterFragmentActivity",
                    )
                val info = keys.promptInfoForKey(
                    call.str("alias"),
                    call.str("title"),
                    call.argument<String>("subtitle"),
                    call.argument<String>("cancelText") ?: "Cancel",
                    call.argument<Boolean>("allowDeviceCredential") ?: false,
                )
                val data = Binding.clientData(call.str("body"), Binding.decodeChallenge(call.str("challenge")))
                Base64Url.encodeStandard(keys.signWithPrompt(fa, call.str("alias"), data, info))
            }
            "deleteKey" -> respond(result) {
                keys.deleteKey(call.str("alias"))
                null
            }
            "isAppAttestSupported" -> result.success(false)
            else -> if (call.method.startsWith("appAttest") || call.method.contains("UserAuthKey")) {
                result.error("UNSUPPORTED_PLATFORM", "This method is only available on iOS", null)
            } else {
                result.notImplemented()
            }
        }
    }
}
