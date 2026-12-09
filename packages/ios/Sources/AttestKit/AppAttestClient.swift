import DeviceCheck
import Foundation

/// Apple App Attest.
///
/// Typical flow:
/// 1. Once per user account on each device (and again after reinstall or restore):
///    `generateKey()`, save the key ID, get a challenge from your server,
///    `attestKey(_:challenge:)`, send the attestation and key ID to your server.
/// 2. For each sensitive call: get a fresh challenge, `generateAssertion(_:body:challenge:)`,
///    send the body and assertion to your server.
///
/// Only `attestKey` talks to Apple. If `attestKey` fails with `serverUnavailable`, retry later with
/// the same key; after any other error, discard the key ID and create a new key. Keys don't survive
/// reinstall or restore; if the server or this API reports `invalidKey`, delete the saved key ID and
/// start again.
@available(iOS 15.0, macOS 11.0, *)
public final class AppAttestClient: @unchecked Sendable {
    public static let shared = AppAttestClient()

    private let service = DCAppAttestService.shared

    public init() {}

    /// False on the Simulator and on unsupported devices. Only Action, extensible SSO and watchOS
    /// extensions are supported; other extension types are unsupported even when this is true.
    public var isSupported: Bool { service.isSupported }

    /// Creates a key in the Secure Enclave. Persist the returned key ID (for example in the Keychain).
    public func generateKey() async throws -> String {
        guard isSupported else { throw AttestKitError.unsupported }
        return try await withCheckedThrowingContinuation { cont in
            service.generateKey { keyId, error in
                if let keyId { cont.resume(returning: keyId) } else { cont.resume(throwing: Self.map(error)) }
            }
        }
    }

    /// Asks Apple to certify the key. `challenge` is the raw challenge from your server;
    /// it is hashed with SHA-256 to form `clientDataHash`, as the server verifier expects.
    /// Apple asks for a one-time challenge of at least 16 bytes.
    public func attestKey(_ keyId: String, challenge: Data) async throws -> Data {
        guard isSupported else { throw AttestKitError.unsupported }
        guard challenge.count >= 16 else { throw AttestKitError.invalidInput("challenge must be at least 16 bytes") }
        let clientDataHash = Binding.sha256(challenge)
        return try await withCheckedThrowingContinuation { cont in
            service.attestKey(keyId, clientDataHash: clientDataHash) { attestation, error in
                if let attestation { cont.resume(returning: attestation) } else { cont.resume(throwing: Self.map(error)) }
            }
        }
    }

    /// Signs `clientData` (hashed with SHA-256) with the attested key. Runs locally, no network call.
    public func generateAssertion(_ keyId: String, clientData: Data) async throws -> Data {
        guard isSupported else { throw AttestKitError.unsupported }
        let clientDataHash = Binding.sha256(clientData)
        return try await withCheckedThrowingContinuation { cont in
            service.generateAssertion(keyId, clientDataHash: clientDataHash) { assertion, error in
                if let assertion { cont.resume(returning: assertion) } else { cont.resume(throwing: Self.map(error)) }
            }
        }
    }

    /// Binds the assertion to `body ‖ challenge` using the shared convention.
    public func generateAssertion(_ keyId: String, body: String, challenge: Data) async throws -> Data {
        try await generateAssertion(keyId, clientData: Binding.clientData(body: body, challenge: challenge))
    }

    static func map(_ error: Error?) -> AttestKitError {
        guard let error else { return .underlying("Unknown App Attest error") }
        let ns = error as NSError
        if ns.domain == DCErrorDomain, let code = DCError.Code(rawValue: ns.code) {
            switch code {
            case .featureUnsupported: return .unsupported
            case .invalidKey: return .invalidKey
            case .serverUnavailable: return .serverUnavailable
            case .invalidInput: return .invalidInput(ns.localizedDescription)
            default: return .underlying(ns.localizedDescription)
            }
        }
        return .underlying(ns.localizedDescription)
    }
}
