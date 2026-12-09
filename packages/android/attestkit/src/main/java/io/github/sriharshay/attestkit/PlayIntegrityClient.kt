package io.github.sriharshay.attestkit

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityException
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenProvider
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import com.google.android.play.core.integrity.model.StandardIntegrityErrorCode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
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
     *
     * Retries transient errors with exponential backoff (1s, 2s, 4s), and re-prepares once
     * when Google reports the provider as invalid, as the error code reference recommends.
     */
    suspend fun requestToken(requestHash: String): String {
        var p = mutex.withLock { provider } ?: throw AttestKitException(
            AttestKitErrorCode.PLAY_INTEGRITY_NOT_PREPARED, "Call prepare() before requestToken()",
        )
        var reprepared = false
        var attempt = 0
        while (true) {
            try {
                return request(p, requestHash)
            } catch (e: CancellationException) {
                throw e
            } catch (e: StandardIntegrityException) {
                when {
                    e.errorCode == StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID && !reprepared -> {
                        reprepared = true
                        val stale = p
                        val number = cloudProjectNumber!!
                        // If another caller already replaced the provider, reuse theirs (prepare is rate limited).
                        p = mutex.withLock { provider.takeIf { it !== stale } ?: createProvider(number).also { provider = it } }
                    }
                    e.errorCode in TRANSIENT && attempt < MAX_RETRIES -> {
                        delay(1000L shl attempt)
                        attempt++
                    }
                    else -> throw AttestKitException(AttestKitErrorCode.PLAY_INTEGRITY_FAILED, "Play Integrity error ${e.errorCode}", e)
                }
            } catch (e: Exception) {
                throw AttestKitException(AttestKitErrorCode.PLAY_INTEGRITY_FAILED, "Play Integrity request failed", e)
            }
        }
    }

    /** Convenience: binds the token to `body ‖ challenge` using the shared convention. */
    suspend fun requestToken(body: String, challenge: ByteArray): String = requestToken(Binding.requestHash(body, challenge))

    private suspend fun createProvider(number: Long): StandardIntegrityTokenProvider = try {
        manager.prepareIntegrityToken(
            PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(number).build(),
        ).await()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        throw AttestKitException(AttestKitErrorCode.PLAY_INTEGRITY_FAILED, "Play Integrity prepare failed", e)
    }

    private suspend fun request(p: StandardIntegrityTokenProvider, requestHash: String): String =
        p.request(StandardIntegrityTokenRequest.builder().setRequestHash(requestHash).build()).await().token()

    private companion object {
        const val MAX_RETRIES = 3

        /** Codes the StandardIntegrityErrorCode reference says to retry with exponential backoff. */
        val TRANSIENT = setOf(
            StandardIntegrityErrorCode.CLIENT_TRANSIENT_ERROR,
            StandardIntegrityErrorCode.GOOGLE_SERVER_UNAVAILABLE,
            StandardIntegrityErrorCode.INTERNAL_ERROR,
            StandardIntegrityErrorCode.TOO_MANY_REQUESTS,
            StandardIntegrityErrorCode.CANNOT_BIND_TO_SERVICE,
        )
    }
}
