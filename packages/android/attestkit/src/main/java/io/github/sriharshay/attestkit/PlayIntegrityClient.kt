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
import kotlinx.coroutines.withTimeout

/**
 * Google Play Integrity, standard requests.
 *
 * Call [prepare] once (for example at app start), then [requestToken] for each sensitive call.
 * Send the token to your server, which decodes it with Google and applies its policy.
 */
class PlayIntegrityClient(
    context: Context,
    /**
     * First retry delay for transient errors; it doubles each time (three retries). The default
     * (1 s, 2 s, 4 s) suits a user waiting on screen. For background work Google suggests 5 s, 10 s, 20 s.
     */
    private val retryBaseDelayMs: Long = 1_000,
) {
    private val manager = IntegrityManagerFactory.createStandard(context.applicationContext)
    private val mutex = Mutex()
    private var provider: StandardIntegrityTokenProvider? = null
    private var cloudProjectNumber: Long? = null

    /**
     * Warms up Play Integrity. Takes a few seconds and times out after a minute, as Google
     * recommends. Google limits this to 5 calls per minute per app instance, so call it once
     * (for example at app start), not before every request.
     */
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
                        delay(retryBaseDelayMs shl attempt)
                        attempt++
                    }
                    else -> throw AttestKitException(
                        AttestKitErrorCode.PLAY_INTEGRITY_FAILED, "Play Integrity error ${e.errorCode}", e, e.errorCode,
                    )
                }
            } catch (e: Exception) {
                throw AttestKitException(AttestKitErrorCode.PLAY_INTEGRITY_FAILED, "Play Integrity request failed", e)
            }
        }
    }

    /** Convenience: binds the token to `body ‖ challenge` using the shared convention. */
    suspend fun requestToken(body: String, challenge: ByteArray): String = requestToken(Binding.requestHash(body, challenge))

    private suspend fun createProvider(number: Long): StandardIntegrityTokenProvider = try {
        withTimeout(PREPARE_TIMEOUT_MS) {
            manager.prepareIntegrityToken(
                PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(number).build(),
            ).await()
        }
    } catch (e: kotlinx.coroutines.TimeoutCancellationException) {
        throw AttestKitException(AttestKitErrorCode.PLAY_INTEGRITY_FAILED, "Play Integrity prepare timed out", e)
    } catch (e: CancellationException) {
        throw e
    } catch (e: StandardIntegrityException) {
        throw AttestKitException(AttestKitErrorCode.PLAY_INTEGRITY_FAILED, "Play Integrity prepare failed: ${e.errorCode}", e, e.errorCode)
    } catch (e: Exception) {
        throw AttestKitException(AttestKitErrorCode.PLAY_INTEGRITY_FAILED, "Play Integrity prepare failed", e)
    }

    private suspend fun request(p: StandardIntegrityTokenProvider, requestHash: String): String =
        p.request(StandardIntegrityTokenRequest.builder().setRequestHash(requestHash).build()).await().token()

    private companion object {
        const val MAX_RETRIES = 3
        const val PREPARE_TIMEOUT_MS = 60_000L

        /**
         * Codes Google's error code reference says to retry with backoff. CANNOT_BIND_TO_SERVICE is
         * deliberately absent: Google says not to retry it, but to ask the user to update the Play Store.
         */
        val TRANSIENT = setOf(
            StandardIntegrityErrorCode.NETWORK_ERROR,
            StandardIntegrityErrorCode.CLIENT_TRANSIENT_ERROR,
            StandardIntegrityErrorCode.GOOGLE_SERVER_UNAVAILABLE,
            StandardIntegrityErrorCode.INTERNAL_ERROR,
            StandardIntegrityErrorCode.TOO_MANY_REQUESTS,
        )
    }
}
