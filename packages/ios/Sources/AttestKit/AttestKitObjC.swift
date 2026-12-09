import Foundation

/// Objective-C facade used by the React Native module (ObjC++) and usable from Objective-C apps.
/// All binary values are passed as `Data`; errors carry `AttestKitError.code` in `userInfo["code"]`.
@available(iOS 15.0, macOS 11.0, *)
@objc(ATKAttestKit)
public final class AttestKitObjC: NSObject {
    @objc public static var isAppAttestSupported: Bool { AppAttestClient.shared.isSupported }

    @objc public static func generateKey(completion: @escaping @Sendable (String?, NSError?) -> Void) {
        Task {
            do { completion(try await AppAttestClient.shared.generateKey(), nil) } catch { completion(nil, nsError(error)) }
        }
    }

    @objc public static func attestKey(_ keyId: String, challenge: Data, completion: @escaping @Sendable (Data?, NSError?) -> Void) {
        Task {
            do { completion(try await AppAttestClient.shared.attestKey(keyId, challenge: challenge), nil) } catch { completion(nil, nsError(error)) }
        }
    }

    @objc public static func generateAssertion(_ keyId: String, body: String, challenge: Data, completion: @escaping @Sendable (Data?, NSError?) -> Void) {
        Task {
            do { completion(try await AppAttestClient.shared.generateAssertion(keyId, body: body, challenge: challenge), nil) } catch { completion(nil, nsError(error)) }
        }
    }

    /// `policy`: "biometryCurrentSet" or "userPresence".
    @objc public static func createUserAuthKey(_ tag: String, policy: String) throws -> Data {
        do {
            guard let parsed = UserAuthKey.Policy(rawValue: policy) else {
                throw AttestKitError.invalidInput("Unknown policy \"\(policy)\"; use biometryCurrentSet or userPresence")
            }
            return try UserAuthKey.create(tag: tag, policy: parsed)
        } catch { throw nsError(error) }
    }

    @objc public static func signRequestWithUserAuthKey(_ tag: String, body: String, challenge: Data, reason: String, completion: @escaping @Sendable (Data?, NSError?) -> Void) {
        // Signing blocks while the prompt is shown, so keep it off the main thread.
        DispatchQueue.global(qos: .userInitiated).async {
            do { completion(try UserAuthKey.signRequest(tag: tag, body: body, challenge: challenge, reason: reason), nil) } catch { completion(nil, nsError(error)) }
        }
    }

    @objc public static func deleteUserAuthKey(_ tag: String) {
        UserAuthKey.delete(tag: tag)
    }

    static func nsError(_ error: Error) -> NSError {
        let e = (error as? AttestKitError) ?? .underlying(error.localizedDescription)
        return NSError(domain: "AttestKit", code: 1, userInfo: [NSLocalizedDescriptionKey: e.message, "code": e.code])
    }
}
