# iOS guide (Swift)

Requirements: iOS 14+, a real device (App Attest doesn't run on the Simulator), and the **App Attest** capability on your App ID.

**Swift Package Manager:** add `https://github.com/sriharsha-y/attestkit` and the `AttestKit` product.
**CocoaPods:** CocoaPods trunk stopped accepting new pods in December 2026, so use `pod 'AttestKit', :git => 'https://github.com/sriharsha-y/attestkit.git', :tag => 'v0.1.0'` (once tagged). The React Native and Flutter packages bundle the iOS core and need neither.

## Entitlement

Add `com.apple.developer.devicecheck.appattest-environment` to your entitlements. Use `development` for debug builds and `production` for release. Your server accepts development attestations only when you allow it (see `allowedEnvironments`). TestFlight and App Store builds use production.

## 1. Register (once per install)

```swift
let client = AppAttestClient.shared
guard client.isSupported else { /* fall back to your policy for unsupported devices */ return }

let keyId = try await client.generateKey()          // persist keyId, e.g. in the Keychain
let challenge = Binding.decodeChallenge(challengeFromServer)!
let attestation = try await client.attestKey(keyId, challenge: challenge)
// Send keyId, attestation.base64EncodedString() and the challenge id to your server.
```

`attestKey` is the only call that contacts Apple. Apple advises keeping it under about 100 requests per second across all installs, so roll out to existing users gradually.

## 2. Each sensitive request

```swift
let challenge = Binding.decodeChallenge(freshChallengeFromServer)!
let assertion = try await client.generateAssertion(keyId, body: body, challenge: challenge)
// Send body, assertion.base64EncodedString() and the challenge id.
```

Assertions are local. The server checks the signature and that the counter increased, then stores the new counter.

## Key lifecycle

Keys don't sync and are lost on reinstall or restore. If an API call fails with `.invalidKey`, or your server rejects the key, delete the saved key ID and register again. `.serverUnavailable` during `attestKey` means retry later with the same key and challenge.

## What App Attest does not tell you

No jailbreak status, boot state, OS version or device model. Apple notes that a compromised device can still pass attestation. Pair it with runtime protection.

## Optional: require Face ID / Touch ID before signing

App Attest keys can't carry a user-auth rule. AttestKit offers a separate Secure Enclave key:

```swift
let publicKeyDER = try UserAuthKey.create(tag: "confirm-key", policy: .biometryCurrentSet)
// Vouch for it at registration: include publicKeyDER in the body of an App Attest assertion.

let signature = try UserAuthKey.signRequest(tag: "confirm-key", body: body, challenge: challenge, reason: "Confirm payment")
```

Add `NSFaceIDUsageDescription` to Info.plist. `sign` and `signRequest` block while the prompt is shown, so call it off the main thread. The key needs a device passcode and is deleted if the passcode is removed. The server verifies the signature with `verifyDeviceSignature`. Unlike Android, your server can't see the rule itself; it trusts that your app created the key with it.

## Errors

`AttestKitError` with a `code`: `UNSUPPORTED`, `INVALID_KEY`, `SERVER_UNAVAILABLE`, `INVALID_INPUT`, `USER_CANCELLED`, `KEYCHAIN_ERROR`, `FAILED`.
