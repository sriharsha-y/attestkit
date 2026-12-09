import Foundation

/// Stable error codes surfaced to apps and to the React Native / Flutter wrappers.
public enum AttestKitError: Error, Equatable {
    /// App Attest isn't available (Simulator, unsupported device, or unsupported app extension).
    case unsupported
    /// The key is unknown, was already attested, was rejected, or (for a user-auth key) stopped
    /// working, for example after biometric re-enrollment. Create and register a new key.
    case invalidKey
    /// Apple's server couldn't be reached. Retry later, with backoff, using the same key and a fresh challenge.
    case serverUnavailable
    case invalidInput(String)
    case userCancelled
    case keychain(OSStatus)
    case underlying(String)

    /// A short code string for logging and for the cross-platform wrappers.
    public var code: String {
        switch self {
        case .unsupported: return "UNSUPPORTED"
        case .invalidKey: return "INVALID_KEY"
        case .serverUnavailable: return "SERVER_UNAVAILABLE"
        case .invalidInput: return "INVALID_INPUT"
        case .userCancelled: return "USER_CANCELLED"
        case .keychain: return "KEYCHAIN_ERROR"
        case .underlying: return "FAILED"
        }
    }

    /// A readable message for logs and for the cross-platform wrappers.
    public var message: String {
        switch self {
        case .unsupported: return "App Attest or the Secure Enclave is not available on this device"
        case .invalidKey: return "The key is unknown, already attested or was rejected; create a new key"
        case .serverUnavailable: return "Apple's App Attest service is unavailable; retry later"
        case .invalidInput(let detail): return detail
        case .userCancelled: return "The user cancelled authentication"
        case .keychain(let status): return "Keychain error \(status)"
        case .underlying(let detail): return detail
        }
    }
}
