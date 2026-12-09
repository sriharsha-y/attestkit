# attestkit_flutter

App attestation for Flutter: **Google Play Integrity**, **Android Key Attestation** and **Apple App Attest**, with request signing. Part of [AttestKit](https://github.com/sriharsha-y/attestkit).

This plugin only produces proofs. Your server must verify them, for example with [`@attestkit/verifier`](https://github.com/sriharsha-y/attestkit/tree/main/packages/verifier-node).

See the [Flutter guide](https://github.com/sriharsha-y/attestkit/blob/main/docs/flutter.md) for setup and a full register-then-sign flow.

```dart
import 'package:attestkit_flutter/attestkit_flutter.dart';

// Android: register once
final chain = await AttestKitAndroid.generateAttestedKey('device-key', challenge);
// Android: each sensitive call
final signature = await AttestKitAndroid.signRequest('device-key', body, freshChallenge);

// iOS: register once
final keyId = await AttestKitIos.generateKey();
final attestation = await AttestKitIos.attestKey(keyId, challenge);
// iOS: each sensitive call
final assertion = await AttestKitIos.generateAssertion(keyId, body, freshChallenge);
```

Requirements: Flutter 3.44+, Android 7.0+ (API 24), iOS 15+, a real device for App Attest.
