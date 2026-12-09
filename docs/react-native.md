# React Native guide

Requirements: React Native 0.88+ with the New Architecture, Android 7.0+, iOS 15+ (or your React Native version's minimum, if higher).

```bash
npm install @attestkit/react-native
cd ios && pod install
```

- **iOS:** nothing extra. The Swift core is bundled inside the pod.
- **Android:** nothing extra. The module pulls `attestkit-android` from Maven Central.

Works with Android Gradle Plugin 8 and 9.

## Register

```ts
import AttestKit from '@attestkit/react-native';
import { Platform } from 'react-native';

const { challengeId, challenge } = await api.post('/v1/challenge');

if (Platform.OS === 'android') {
  const certificateChain = await AttestKit.android.generateAttestedKey('device-key', challenge);
  await api.post('/v1/android/register', { userId, challengeId, certificateChain });
} else if (await AttestKit.ios.isAppAttestSupported()) {
  const keyId = await AttestKit.ios.generateKey(); // persist it
  const attestation = await AttestKit.ios.attestKey(keyId, challenge);
  await api.post('/v1/ios/register', { userId, challengeId, keyId, attestation });
}
```

## Each sensitive request

```ts
const body = JSON.stringify({ payee: 'X', amount: 100 });
const { challengeId, challenge } = await api.post('/v1/challenge');

if (Platform.OS === 'android') {
  const signature = await AttestKit.android.signRequest('device-key', body, challenge);
  await api.post('/v1/android/verify', { userId, challengeId, body, signature });
} else {
  const assertion = await AttestKit.ios.generateAssertion(keyId, body, challenge);
  await api.post('/v1/ios/verify', { userId, challengeId, body, assertion });
}
```

Send `body` exactly as signed. Optional Play Integrity: `AttestKit.android.preparePlayIntegrity(projectNumber)` once, then `requestPlayIntegrityToken(body, challenge)`.

## Optional user authentication

- Android: `generateAttestedKey(alias, challenge, { userAuthentication: { timeoutSeconds: 0 } })`, then `signRequestWithPrompt(alias, body, challenge, { title: 'Confirm' })`. To also accept the PIN, set `allowDeviceCredential: true` inside `userAuthentication` and in the prompt options (every-use keys: Android 11+; time-window keys: every version).
- iOS: `createUserAuthKey(tag)`, then `signRequestWithUserAuthKey(tag, body, challenge, 'Confirm payment')`.


## Error codes

| Platform | Codes |
|---|---|
| Android | `INVALID_INPUT`, `KEY_NOT_FOUND`, `KEY_INVALIDATED`, `KEY_GENERATION_FAILED`, `SIGNING_FAILED`, `USER_AUTH_REQUIRED`, `USER_AUTH_FAILED`, `USER_CANCELLED`, `ACTIVITY_UNAVAILABLE`, `PLAY_INTEGRITY_NOT_PREPARED`, `PLAY_INTEGRITY_FAILED`, `FAILED` |
| iOS | `UNSUPPORTED`, `INVALID_KEY`, `SERVER_UNAVAILABLE`, `INVALID_INPUT`, `USER_CANCELLED`, `KEYCHAIN_ERROR`, `FAILED` |
| Both | `UNSUPPORTED_PLATFORM` when a platform-specific method is called on the other platform |

A missing key is `KEY_NOT_FOUND` on Android; an unusable one (for example after biometrics changed) is `KEY_INVALIDATED`. On iOS both are `INVALID_KEY`. In each case, register again.

## Example app

See [`packages/react-native/example`](../packages/react-native/example) (**example only**, not production code).
