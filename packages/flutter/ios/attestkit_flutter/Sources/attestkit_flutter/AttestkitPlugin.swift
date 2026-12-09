import Flutter
import Foundation

public class AttestkitPlugin: NSObject, FlutterPlugin {
    public static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(name: "io.github.sriharshay.attestkit", binaryMessenger: registrar.messenger())
        registrar.addMethodCallDelegate(AttestkitPlugin(), channel: channel)
    }

    private func fail(_ result: @escaping FlutterResult, _ error: Error) {
        let e = (error as? AttestKitError) ?? .underlying(error.localizedDescription)
        DispatchQueue.main.async { result(FlutterError(code: e.code, message: e.message, details: nil)) }
    }

    private func ok(_ result: @escaping FlutterResult, _ value: Any?) {
        DispatchQueue.main.async { result(value) }
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let args = call.arguments as? [String: Any] ?? [:]
        func str(_ key: String) throws -> String {
            guard let v = args[key] as? String else { throw AttestKitError.invalidInput("Missing argument: \(key)") }
            return v
        }
        func challenge() throws -> Data {
            guard let d = Binding.decodeChallenge(try str("challenge")) else { throw AttestKitError.invalidInput("challenge is not base64url") }
            return d
        }

        switch call.method {
        case "isAppAttestSupported":
            result(AppAttestClient.shared.isSupported)
        case "appAttestGenerateKey":
            Task {
                do { ok(result, try await AppAttestClient.shared.generateKey()) } catch { fail(result, error) }
            }
        case "appAttestAttestKey":
            Task {
                do { ok(result, try await AppAttestClient.shared.attestKey(try str("keyId"), challenge: try challenge()).base64EncodedString()) } catch { fail(result, error) }
            }
        case "appAttestGenerateAssertion":
            Task {
                do {
                    let assertion = try await AppAttestClient.shared.generateAssertion(try str("keyId"), body: try str("body"), challenge: try challenge())
                    ok(result, assertion.base64EncodedString())
                } catch { fail(result, error) }
            }
        case "createUserAuthKey":
            do {
                let name = try str("policy")
                guard let policy = UserAuthKey.Policy(rawValue: name) else {
                    throw AttestKitError.invalidInput("Unknown policy \"\(name)\"; use biometryCurrentSet or userPresence")
                }
                result(try UserAuthKey.create(tag: try str("tag"), policy: policy).base64EncodedString())
            } catch { fail(result, error) }
        case "signRequestWithUserAuthKey":
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let sig = try UserAuthKey.signRequest(tag: try str("tag"), body: try str("body"), challenge: try challenge(), reason: try str("reason"))
                    self.ok(result, sig.base64EncodedString())
                } catch { self.fail(result, error) }
            }
        case "deleteUserAuthKey":
            do { UserAuthKey.delete(tag: try str("tag")); result(nil) } catch { fail(result, error) }
        case "preparePlayIntegrity", "requestPlayIntegrityToken", "generateAttestedKey", "signRequest", "signRequestWithPrompt", "deleteKey":
            result(FlutterError(code: "UNSUPPORTED_PLATFORM", message: "This method is only available on Android", details: nil))
        default:
            result(FlutterMethodNotImplemented)
        }
    }
}
