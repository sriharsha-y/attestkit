import CryptoKit
import Foundation

/// The binding convention shared by every AttestKit SDK and the server verifier:
/// `clientData = UTF-8(body) || challengeBytes`.
public enum Binding {
    /// Bytes to hash for an App Attest assertion, or to sign with a user-auth key.
    public static func clientData(body: String, challenge: Data) -> Data {
        var data = Data(body.utf8)
        data.append(challenge)
        return data
    }

    public static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    /// Decodes a challenge sent by the server as base64url (padding optional).
    public static func decodeChallenge(_ base64URL: String) -> Data? {
        var s = base64URL.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s.append("=") }
        return Data(base64Encoded: s)
    }
}
