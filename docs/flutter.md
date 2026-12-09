# Flutter guide

Requirements: Android 7.0+, iOS 14+.

```yaml
dependencies:
  attestkit_flutter: ^0.1.0
```

- **iOS:** set `platform :ios, '14.0'` in `ios/Podfile`. The Swift core is bundled inside the plugin.
- **Android:** until `attestkit-android` is on Maven Central, run `cd packages/android && ./gradlew publishToMavenLocal`, add `mavenLocal()` to `allprojects.repositories` in `android/build.gradle(.kts)`, and set `minSdk = 24`.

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

- Android: `generateAttestedKey(alias, challenge, userAuthentication: const UserAuthentication())`, then `signRequestWithPrompt(alias, body, challenge, title: 'Confirm')`. To also accept the PIN (Android 11+), use `const UserAuthentication(allowDeviceCredential: true)` and pass `allowDeviceCredential: true` to `signRequestWithPrompt`.
- iOS: `createUserAuthKey(tag)`, then `signRequestWithUserAuthKey(tag, body, challenge, 'Confirm payment')`.


## Error codes

| Platform | Codes (`AttestKitException.code`) |
|---|---|
| Android | `KEY_NOT_FOUND`, `KEY_GENERATION_FAILED`, `SIGNING_FAILED`, `USER_AUTH_REQUIRED`, `USER_AUTH_FAILED`, `USER_CANCELLED`, `PLAY_INTEGRITY_NOT_PREPARED`, `PLAY_INTEGRITY_FAILED`, `STRONGBOX_UNAVAILABLE`, `INVALID_INPUT`, `FAILED` |
| iOS | `UNSUPPORTED`, `INVALID_KEY`, `SERVER_UNAVAILABLE`, `INVALID_INPUT`, `USER_CANCELLED`, `KEYCHAIN_ERROR`, `FAILED` |
| Both | `UNSUPPORTED_PLATFORM` when a platform-specific method is called on the other platform |

A missing or invalidated key is `KEY_NOT_FOUND` on Android and `INVALID_KEY` on iOS: register again.

## Example app

See [`packages/flutter/example`](../packages/flutter/example).
