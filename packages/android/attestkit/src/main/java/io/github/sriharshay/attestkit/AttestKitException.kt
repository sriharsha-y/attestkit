package io.github.sriharshay.attestkit

/** Stable error codes surfaced to apps and to the React Native / Flutter wrappers. */
enum class AttestKitErrorCode {
    /** A bad argument, for example an empty or oversized challenge. */
    INVALID_INPUT,
    PLAY_INTEGRITY_NOT_PREPARED,
    PLAY_INTEGRITY_FAILED,
    KEY_GENERATION_FAILED,
    KEY_NOT_FOUND,
    /** The key exists but can no longer be used (for example after biometric re-enrollment). Create and register a new one. */
    KEY_INVALIDATED,
    /** A prompt was needed but no resumed FragmentActivity was available. */
    ACTIVITY_UNAVAILABLE,
    USER_AUTH_REQUIRED,
    USER_AUTH_FAILED,
    USER_CANCELLED,
    SIGNING_FAILED,
}

class AttestKitException(
    val code: AttestKitErrorCode,
    message: String,
    cause: Throwable? = null,
    /** For PLAY_INTEGRITY_FAILED: Google's StandardIntegrityErrorCode, when there is one. */
    val playIntegrityErrorCode: Int? = null,
) : Exception(message, cause)
