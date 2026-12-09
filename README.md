<p align="center">
  <img src="docs/assets/banner.svg" alt="AttestKit: open-source app attestation for Android, iOS, React Native and Flutter" width="100%">
</p>

# AttestKit: App Attestation for Android, iOS, React Native and Flutter

[![CI](https://github.com/sriharsha-y/attestkit/actions/workflows/ci.yml/badge.svg)](https://github.com/sriharsha-y/attestkit/actions/workflows/ci.yml)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.sriharsha-y/attestkit-android)](https://central.sonatype.com/artifact/io.github.sriharsha-y/attestkit-android)
[![npm verifier](https://img.shields.io/npm/v/@attestkit/verifier?label=%40attestkit%2Fverifier)](https://www.npmjs.com/package/@attestkit/verifier)
[![npm react-native](https://img.shields.io/npm/v/@attestkit/react-native?label=%40attestkit%2Freact-native)](https://www.npmjs.com/package/@attestkit/react-native)
[![pub.dev](https://img.shields.io/pub/v/attestkit_flutter)](https://pub.dev/packages/attestkit_flutter)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Prove that API requests come from your real app on a real device.** AttestKit is an open-source toolkit for **Google Play Integrity**, **Android Key Attestation** and **Apple App Attest**, with mobile SDKs for native Android (Kotlin), native iOS (Swift), React Native and Flutter, plus a server **verifier library** and an **example server**.

> Status: **0.1.1, early release.** APIs may change before 1.0. CocoaPods trunk became read-only on December 2, 2026, so iOS installs through Swift Package Manager or CocoaPods from git.

## Why

Anyone can call your API with a script or a modified copy of your app. Attestation lets something you trust vouch for the app and the device using a key the attacker can't copy, and your server checks that proof before running business logic.

| Platform | Mechanism | Who vouches | What it proves |
|---|---|---|---|
| Android | **Play Integrity** | Google | Genuine Play-recognized app, certified device, licence, risk signals |
| Android | **Key Attestation** | The phone's secure chip (TEE / StrongBox) | Hardware-bound key, verified boot, locked bootloader, patch level, app signing cert |
| iOS | **App Attest** | Apple + Secure Enclave | Hardware-bound key inside your genuine app (Team ID + bundle ID) |

New to this? Read [How attestation works](docs/how-it-works.md).

## What's in the box

| Package | Path | Install |
|---|---|---|
| Android SDK (Kotlin) | [`packages/android`](packages/android) | `io.github.sriharsha-y:attestkit-android` |
| iOS SDK (Swift) | [`packages/ios`](packages/ios) | Swift Package Manager: this repo URL (or CocoaPods from git) |
| React Native (New Architecture) | [`packages/react-native`](packages/react-native) | `@attestkit/react-native` |
| Flutter plugin | [`packages/flutter`](packages/flutter) | `attestkit_flutter` |
| Server verifier (Node.js / TypeScript) | [`packages/verifier-node`](packages/verifier-node) | `@attestkit/verifier` |
| Example server (**example only**) | [`examples/server-node`](examples/server-node) | — |
| Example apps (**example only**) | [`packages/react-native/example`](packages/react-native/example), [`packages/flutter/example`](packages/flutter/example) | — |

## Quick start

The flow is the same everywhere:

1. **Register once.** Your server issues a challenge. The app creates an attested key (Android key attestation / iOS App Attest) and sends the proof. The server verifies it and stores the public key.
2. **Each sensitive call.** The app gets a fresh challenge and signs `body ‖ challenge` (Android) or creates an assertion over it (iOS). Optionally it also sends a Play Integrity token. The server verifies before running business logic.

**Android (Kotlin)**

```kotlin
val keys = KeyAttestationClient()
val chain = keys.generateAttestedKey("device-key", Binding.decodeChallenge(challenge)).certificateChain
// later, per request
val signature = keys.signRequest("device-key", body, Binding.decodeChallenge(freshChallenge))
```

**iOS (Swift)**

```swift
let keyId = try await AppAttestClient.shared.generateKey()
let attestation = try await AppAttestClient.shared.attestKey(keyId, challenge: challengeData)
// later, per request
let assertion = try await AppAttestClient.shared.generateAssertion(keyId, body: body, challenge: freshChallengeData)
```

**React Native**

```ts
import AttestKit from '@attestkit/react-native';
const chain = await AttestKit.android.generateAttestedKey('device-key', challenge);
const assertion = await AttestKit.ios.generateAssertion(keyId, body, freshChallenge);
```

**Flutter**

```dart
final chain = await AttestKitAndroid.generateAttestedKey('device-key', challenge);
final assertion = await AttestKitIos.generateAssertion(keyId, body, freshChallenge);
```

**Server (Node.js)**

```ts
import { verifyAndroidKeyAttestation, verifyAppAttestAssertion, buildClientData } from '@attestkit/verifier';
```

Full guides: [Android](docs/android.md) · [iOS](docs/ios.md) · [React Native](docs/react-native.md) · [Flutter](docs/flutter.md) · [Server](docs/server.md)

## Security

- Verification must happen on **your server**, never on the device.
- Everything under `examples/` is **example code**, not production code. Read the [production checklist](docs/production-checklist.md).
- Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache-2.0](LICENSE)

---

Keywords: app attestation, Play Integrity API, SafetyNet replacement, Android key attestation, hardware-backed keys, StrongBox, Apple App Attest, DeviceCheck, Secure Enclave, React Native app integrity, Flutter app integrity, API abuse protection, device integrity, anti-tampering, mobile API security.
