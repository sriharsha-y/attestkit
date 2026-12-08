# React Native guide

Requirements: React Native New Architecture, Android 7.0+, iOS 14+.

```bash
npm install @attestkit/react-native
cd ios && pod install
```

Until the native SDKs are published, local development needs:

- Android: `cd packages/android && ./gradlew publishToMavenLocal` (the module's build.gradle already lists `mavenLocal()`).
- iOS: in your Podfile, `pod 'AttestKit', :path => '<path to this repo>'`.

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

- Android: `generateAttestedKey(alias, challenge, { userAuthentication: { timeoutSeconds: 0 } })`, then `signRequestWithPrompt(alias, body, challenge, { title: 'Confirm' })`.
- iOS: `createUserAuthKey(tag)`, then `signRequestWithUserAuthKey(tag, body, challenge, 'Confirm payment')`.

Errors reject with a `code` (for example `INVALID_KEY`, `USER_CANCELLED`, `UNSUPPORTED_PLATFORM`).
