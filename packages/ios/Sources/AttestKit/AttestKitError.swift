import Foundation

/// Stable error codes surfaced to apps and to the React Native / Flutter wrappers.
public enum AttestKitError: Error, Equatable {
    /// App Attest isn't available (Simulator, unsupported device, or unsupported app extension).
    case unsupported
    /// The key is unknown, was already attested, or the service rejected it. Create a new key.
    case invalidKey
    /// Apple's server couldn't be reached. Retry later with the same key and challenge.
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
}
