import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Optional: a Secure Enclave key that requires Face ID / Touch ID (or the passcode) for every signature.
///
/// App Attest keys can't carry such a rule, so this is a separate key. Apple doesn't attest it:
/// vouch for it by sending `publicKeyDER` inside an App Attest assertion at registration
/// (see docs/ios.md). Your server can't see the rule itself; it trusts that this code set it.
@available(iOS 14.0, macOS 11.0, *)
public enum UserAuthKey {
    public enum Policy {
        /// Face ID / Touch ID only; the key stops working if biometrics are re-enrolled.
        case biometryCurrentSet
        /// Biometrics or the device passcode.
        case userPresence

        var flags: SecAccessControlCreateFlags {
            switch self {
            case .biometryCurrentSet: return [.privateKeyUsage, .biometryCurrentSet]
            case .userPresence: return [.privateKeyUsage, .userPresence]
            }
        }
    }

    private static let service = "io.github.sriharshay.attestkit.userauth"

    /// Creates (or replaces) the key stored under `tag` and returns its public key as DER (SPKI).
    public static func create(tag: String, policy: Policy) throws -> Data {
        guard SecureEnclave.isAvailable else { throw AttestKitError.unsupported }
        var cfError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, policy.flags, &cfError) else {
            throw AttestKitError.underlying(cfError?.takeRetainedValue().localizedDescription ?? "Access control failed")
        }
        let key: SecureEnclave.P256.Signing.PrivateKey
        do {
            key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        } catch {
            throw AttestKitError.underlying(error.localizedDescription)
        }
        try store(tag: tag, blob: key.dataRepresentation)
        return key.publicKey.derRepresentation
    }

    /// Signs `data` (SHA-256 / ECDSA P-256, DER signature). The system shows the authentication prompt.
    public static func sign(tag: String, data: Data, reason: String) throws -> Data {
        let blob = try load(tag: tag)
        let context = LAContext()
        context.localizedReason = reason
        do {
            let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context)
            return try key.signature(for: data).derRepresentation
        } catch let error as LAError where error.code == .userCancel || error.code == .appCancel || error.code == .systemCancel {
            throw AttestKitError.userCancelled
        } catch {
            throw AttestKitError.underlying(error.localizedDescription)
        }
    }

    /// Signs `body ‖ challenge` using the shared convention.
    public static func signRequest(tag: String, body: String, challenge: Data, reason: String) throws -> Data {
        try sign(tag: tag, data: Binding.clientData(body: body, challenge: challenge), reason: reason)
    }

    public static func delete(tag: String) {
        SecItemDelete(query(tag: tag) as CFDictionary)
    }

    private static func query(tag: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: tag]
    }

    private static func store(tag: String, blob: Data) throws {
        delete(tag: tag)
        var q = query(tag: tag)
        q[kSecValueData as String] = blob
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        let status = SecItemAdd(q as CFDictionary, nil)
        guard status == errSecSuccess else { throw AttestKitError.keychain(status) }
    }

    private static func load(tag: String) throws -> Data {
        var q = query(tag: tag)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        guard status == errSecSuccess, let data = out as? Data else { throw AttestKitError.keychain(status) }
        return data
    }
}
