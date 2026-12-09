# iOS guide (Swift)

Requirements: iOS 15+, a real device (App Attest doesn't run on the Simulator), and the **App Attest** capability on your App ID.

**Swift Package Manager:** add `https://github.com/sriharsha-y/attestkit` and the `AttestKit` product.
**CocoaPods:** CocoaPods trunk became read-only on December 2, 2026 (no new pods or versions), so use `pod 'AttestKit', :git => 'https://github.com/sriharsha-y/attestkit.git', :tag => 'v0.1.1'`. The React Native and Flutter packages bundle the iOS core and need neither.

**App extensions and App Clips:** App Attest supports Action, extensible SSO and watchOS extensions only; other extension types are unsupported even when `isSupported` is true. An App Clip should store its key ID in a shared container so the full app reuses the same key. Extensions and App Clips need the entitlement too.

**macOS:** the package builds for macOS so its tests run on a Mac host. The server verifier doesn't support macOS App Attest yet (it needs extra checks), so don't ship it on macOS.

## Entitlement

Add `com.apple.developer.devicecheck.appattest-environment` to your entitlements. Use `development` for debug builds and `production` for release. Your server accepts development attestations only when you allow it (see `allowedEnvironments`). TestFlight and App Store builds use production.

## 1. Register (once per user account on each device)

Apple asks for one key per user account on each device; don't share a key between users. Register again after reinstall or restore.

```swift
let client = AppAttestClient.shared
guard client.isSupported else { /* fall back to your policy for unsupported devices */ return }

let keyId = try await client.generateKey()          // persist keyId, e.g. in the Keychain
guard let challenge = Binding.decodeChallenge(challengeFromServer) else { return }  // at least 16 bytes
let attestation = try await client.attestKey(keyId, challenge: challenge)
// Send keyId, attestation.base64EncodedString() and the challenge id to your server.
```

`attestKey` is the only call that contacts Apple. Apple advises keeping it under about 100 requests per second across all installs, so roll out to existing users gradually.

## 2. Each sensitive request

```swift
guard let challenge = Binding.decodeChallenge(freshChallengeFromServer) else { return }
let assertion = try await client.generateAssertion(keyId, body: body, challenge: challenge)
// Send body, assertion.base64EncodedString() and the challenge id.
```

Assertions are local. The server checks the signature and that the counter increased, then stores the new counter.

On iOS 27 and later, attestations and assertions also carry Apple's validation category (for example App Store, TestFlight or development build) and the app's bundle version. `@attestkit/verifier` reads both, and you choose which categories to accept (see the [server guide](server.md)).

## Key lifecycle

Keys don't sync and are lost on reinstall or restore. If an API call fails with `.invalidKey`, or your server rejects the key, delete the saved key ID and register again.

If `attestKey` fails with `.serverUnavailable`, retry later with backoff, using the same key and a fresh challenge (challenges are single-use). After any other `attestKey` error, discard the key ID and create a new key, as Apple advises.

## What App Attest does not tell you

No jailbreak status, boot state, OS version or device model. Apple notes that a compromised device can still pass attestation. Pair it with runtime protection.

## Optional: require Face ID / Touch ID before signing

App Attest keys can't carry a user-auth rule. AttestKit offers a separate Secure Enclave key:

```swift
let publicKeyDER = try UserAuthKey.create(tag: "confirm-key", policy: .biometryCurrentSet)
// Vouch for it at registration: include publicKeyDER in the body of an App Attest assertion.
// The server converts it to PEM for verifyDeviceSignature (see docs/server.md).

let signature = try UserAuthKey.signRequest(tag: "confirm-key", body: body, challenge: challenge, reason: "Confirm payment")
```

With `.biometryCurrentSet`, the passcode fallback button is hidden, and the key stops working if Face ID or Touch ID is re-enrolled: signing then fails with `.invalidKey`, so create and register a new key. `create` replaces any key under the same tag, which makes the public key your server holds stale.

Add `NSFaceIDUsageDescription` to Info.plist. `sign` and `signRequest` block while the prompt is shown, so call it off the main thread. The key needs a device passcode and is deleted if the passcode is removed. The server verifies the signature with `verifyDeviceSignature`. Unlike Android, your server can't see the rule itself; it trusts that your app created the key with it.

## Errors

`AttestKitError` with a `code`: `UNSUPPORTED`, `INVALID_KEY`, `SERVER_UNAVAILABLE`, `INVALID_INPUT`, `USER_CANCELLED`, `KEYCHAIN_ERROR`, `FAILED`.
