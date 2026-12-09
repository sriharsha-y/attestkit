# Flutter guide

Requirements: Flutter 3.44+ (Dart 3.12+), Android 7.0+ (API 24), iOS 15+.

```yaml
dependencies:
  attestkit_flutter: ^0.1.0
```

- **iOS:** set the Runner target's iOS deployment target to 15.0. The plugin supports Swift Package Manager (Flutter's default) and CocoaPods; with CocoaPods, also set `platform :ios, '15.0'` in `ios/Podfile`. The Swift core is bundled inside the plugin.
- **Android:** set `minSdk = 24` in `android/app/build.gradle(.kts)`. The plugin pulls `attestkit-android` from Maven Central.

For the optional biometric prompt on Android, `MainActivity` must extend `FlutterFragmentActivity`.

## Register

```dart
import 'dart:io';
import 'package:attestkit_flutter/attestkit_flutter.dart';

final c = await api.challenge(); // { challengeId, challenge }

if (Platform.isAndroid) {
  final chain = await AttestKitAndroid.generateAttestedKey('device-key', c.challenge);
  await api.post('/v1/android/register', {'userId': userId, 'challengeId': c.challengeId, 'certificateChain': chain});
} else if (await AttestKitIos.isAppAttestSupported()) {
  final keyId = await AttestKitIos.generateKey(); // persist it
  final attestation = await AttestKitIos.attestKey(keyId, c.challenge);
  await api.post('/v1/ios/register', {'userId': userId, 'challengeId': c.challengeId, 'keyId': keyId, 'attestation': attestation});
}
```

## Each sensitive request

```dart
final body = jsonEncode({'payee': 'X', 'amount': 100});
final c = await api.challenge();
if (Platform.isAndroid) {
  final signature = await AttestKitAndroid.signRequest('device-key', body, c.challenge);
  // POST /v1/android/verify { userId, challengeId, body, signature }
} else {
  final assertion = await AttestKitIos.generateAssertion(keyId, body, c.challenge);
  // POST /v1/ios/verify { userId, challengeId, body, assertion }
}
```

Send `body` exactly as signed. Optional Play Integrity: `AttestKitAndroid.preparePlayIntegrity(projectNumber)` then `requestPlayIntegrityToken(body, challenge)`.

## Optional user authentication

- Android: `generateAttestedKey(alias, challenge, userAuthentication: const UserAuthentication())`, then `signRequestWithPrompt(alias, body, challenge, title: 'Confirm')`. To also accept the PIN (every-use keys: Android 11+; time-window keys: every version), use `const UserAuthentication(allowDeviceCredential: true)` and pass `allowDeviceCredential: true` to `signRequestWithPrompt`.
- iOS: `createUserAuthKey(tag)`, then `signRequestWithUserAuthKey(tag, body, challenge, 'Confirm payment')`.


## Error codes

| Platform | Codes (`AttestKitException.code`) |
|---|---|
| Android | `INVALID_INPUT`, `KEY_NOT_FOUND`, `KEY_INVALIDATED`, `KEY_GENERATION_FAILED`, `SIGNING_FAILED`, `USER_AUTH_REQUIRED`, `USER_AUTH_FAILED`, `USER_CANCELLED`, `ACTIVITY_UNAVAILABLE`, `PLAY_INTEGRITY_NOT_PREPARED`, `PLAY_INTEGRITY_FAILED`, `FAILED` |
| iOS | `UNSUPPORTED`, `INVALID_KEY`, `SERVER_UNAVAILABLE`, `INVALID_INPUT`, `USER_CANCELLED`, `KEYCHAIN_ERROR`, `FAILED` |
| Both | `UNSUPPORTED_PLATFORM` when a platform-specific method is called on the other platform |

A missing key is `KEY_NOT_FOUND` on Android; an unusable one (for example after biometrics changed) is `KEY_INVALIDATED`. On iOS both are `INVALID_KEY`. In each case, register again.

## Example app

See [`packages/flutter/example`](../packages/flutter/example) (**example only**, not production code).
