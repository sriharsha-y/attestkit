package io.github.sriharshay.attestkit

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityException
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenProvider
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import com.google.android.play.core.integrity.model.StandardIntegrityErrorCode
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.tasks.await

/**
 * Google Play Integrity, standard requests.
 *
 * Call [prepare] once (for example at app start), then [requestToken] for each sensitive call.
 * Send the token to your server, which decodes it with Google and applies its policy.
 */
class PlayIntegrityClient(context: Context) {
    private val manager = IntegrityManagerFactory.createStandard(context.applicationContext)
    private val mutex = Mutex()
    private var provider: StandardIntegrityTokenProvider? = null
    private var cloudProjectNumber: Long? = null

    /** Warms up Play Integrity. Takes a few seconds; safe to call again. */
    suspend fun prepare(cloudProjectNumber: Long) {
        mutex.withLock {
            this.cloudProjectNumber = cloudProjectNumber
            provider = createProvider(cloudProjectNumber)
        }
    }

    /**
     * Requests a token bound to [requestHash] (use [Binding.requestHash]).
     * Re-prepares once if Google reports the provider as invalid.
     */
    suspend fun requestToken(requestHash: String): String {
        val p = mutex.withLock { provider } ?: throw AttestKitException(
            AttestKitErrorCode.PLAY_INTEGRITY_NOT_PREPARED, "Call prepare() before requestToken()",
        )
        return try {
            request(p, requestHash)
        } catch (e: StandardIntegrityException) {
            if (e.errorCode != StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID) {
                throw AttestKitException(AttestKitErrorCode.PLAY_INTEGRITY_FAILED, "Play Integrity error ${e.errorCode}", e)
            }
            val number = cloudProjectNumber!!
            val fresh = mutex.withLock { createProvider(number).also { provider = it } }
            try {
                request(fresh, requestHash)
            } catch (e2: Exception) {
                throw AttestKitException(AttestKitErrorCode.PLAY_INTEGRITY_FAILED, "Play Integrity failed after re-prepare", e2)
            }
        } catch (e: AttestKitException) {
            throw e
        } catch (e: Exception) {
            throw AttestKitException(AttestKitErrorCode.PLAY_INTEGRITY_FAILED, "Play Integrity request failed", e)
        }
    }

    /** Convenience: binds the token to `body ‖ challenge` using the shared convention. */
    suspend fun requestToken(body: String, challenge: ByteArray): String = requestToken(Binding.requestHash(body, challenge))

    private suspend fun createProvider(number: Long): StandardIntegrityTokenProvider = try {
        manager.prepareIntegrityToken(
            PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(number).build(),
        ).await()
    } catch (e: Exception) {
        throw AttestKitException(AttestKitErrorCode.PLAY_INTEGRITY_FAILED, "Play Integrity prepare failed", e)
    }

    private suspend fun request(p: StandardIntegrityTokenProvider, requestHash: String): String =
        p.request(StandardIntegrityTokenRequest.builder().setRequestHash(requestHash).build()).await().token()
}
