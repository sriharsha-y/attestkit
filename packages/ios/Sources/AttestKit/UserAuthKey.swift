import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Optional: a Secure Enclave key that requires Face ID / Touch ID (or the passcode) for every signature.
///
/// App Attest keys can't carry such a rule, so this is a separate key. Apple doesn't attest it:
/// vouch for it by sending `publicKeyDER` inside an App Attest assertion at registration
/// (see docs/ios.md). Your server can't see the rule itself; it trusts that this code set it.
///
/// The key requires a device passcode; removing the passcode deletes it.
@available(iOS 14.0, macOS 11.0, *)
public enum UserAuthKey {
    public enum Policy: String {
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
        let access = try accessControl(policy)
        let key: SecureEnclave.P256.Signing.PrivateKey
        do {
            key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        } catch {
            throw AttestKitError.underlying(error.localizedDescription)
        }
        try store(tag: tag, blob: key.dataRepresentation, policy: policy)
        return key.publicKey.derRepresentation
    }

    /// Shows the system authentication prompt, then signs `data` (ECDSA P-256 over SHA-256, DER).
    /// Blocks until the user responds: call it off the main thread.
    public static func sign(tag: String, data: Data, reason: String) throws -> Data {
        let (blob, policy) = try load(tag: tag)
        let context = LAContext()
        // Authenticate first: LocalAuthentication reports cancellation as LAError, which signing errors don't.
        try evaluate(context, access: try accessControl(policy), reason: reason)
        do {
            let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context)
            return try key.signature(for: data).derRepresentation
        } catch {
            let ns = error as NSError
            throw AttestKitError.underlying("\(ns.domain) \(ns.code): \(ns.localizedDescription)")
        }
    }

    /// Signs `body ‖ challenge` using the shared convention.
    public static func signRequest(tag: String, body: String, challenge: Data, reason: String) throws -> Data {
        try sign(tag: tag, data: Binding.clientData(body: body, challenge: challenge), reason: reason)
    }

    public static func delete(tag: String) {
        SecItemDelete(query(tag: tag) as CFDictionary)
    }

    private static func accessControl(_ policy: Policy) throws -> SecAccessControl {
        var cfError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, policy.flags, &cfError) else {
            throw AttestKitError.underlying(cfError?.takeRetainedValue().localizedDescription ?? "Access control failed")
        }
        return access
    }

    private static func evaluate(_ context: LAContext, access: SecAccessControl, reason: String) throws {
        final class Outcome: @unchecked Sendable { var error: Error? } // written once, read after wait()
        let done = DispatchSemaphore(value: 0)
        let outcome = Outcome()
        context.evaluateAccessControl(access, operation: .useKeySign, localizedReason: reason) { ok, error in
            if !ok { outcome.error = error ?? AttestKitError.underlying("Authentication failed") }
            done.signal()
        }
        done.wait()
        guard let failure = outcome.error else { return }
        let ns = failure as NSError
        let cancelCodes: Set<Int> = [LAError.Code.userCancel.rawValue, LAError.Code.appCancel.rawValue, LAError.Code.systemCancel.rawValue]
        if ns.domain == LAErrorDomain && cancelCodes.contains(ns.code) { throw AttestKitError.userCancelled }
        throw AttestKitError.underlying("\(ns.domain) \(ns.code): \(ns.localizedDescription)")
    }

    private static func query(tag: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: tag,
            // Use the iOS-style keychain on macOS too, so kSecAttrAccessible is honoured.
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    private static func store(tag: String, blob: Data, policy: Policy) throws {
        delete(tag: tag)
        var q = query(tag: tag)
        q[kSecValueData as String] = blob
        q[kSecAttrGeneric as String] = Data(policy.rawValue.utf8)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        let status = SecItemAdd(q as CFDictionary, nil)
        guard status == errSecSuccess else { throw AttestKitError.keychain(status) }
    }

    private static func load(tag: String) throws -> (Data, Policy) {
        var q = query(tag: tag)
        q[kSecReturnData as String] = true
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { throw AttestKitError.invalidKey }
        guard status == errSecSuccess,
              let item = out as? [String: Any],
              let data = item[kSecValueData as String] as? Data
        else { throw AttestKitError.keychain(status) }
        let raw = (item[kSecAttrGeneric as String] as? Data).flatMap { String(data: $0, encoding: .utf8) }
        return (data, raw.flatMap(Policy.init(rawValue:)) ?? .biometryCurrentSet)
    }
}
