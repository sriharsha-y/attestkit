package io.github.sriharshay.attestkit

/** Stable error codes surfaced to apps and to the React Native / Flutter wrappers. */
enum class AttestKitErrorCode {
    PLAY_INTEGRITY_NOT_PREPARED,
    PLAY_INTEGRITY_FAILED,
    STRONGBOX_UNAVAILABLE,
    KEY_GENERATION_FAILED,
    KEY_NOT_FOUND,
    USER_AUTH_REQUIRED,
    USER_AUTH_FAILED,
    USER_CANCELLED,
    SIGNING_FAILED,
}

class AttestKitException(
    val code: AttestKitErrorCode,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)
