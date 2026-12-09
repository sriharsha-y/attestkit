# @attestkit/react-native

App attestation for React Native: **Google Play Integrity**, **Android Key Attestation** and **Apple App Attest**, with request signing. A New Architecture TurboModule, part of [AttestKit](https://github.com/sriharsha-y/attestkit).

This package only produces proofs. Your server must verify them, for example with [`@attestkit/verifier`](https://www.npmjs.com/package/@attestkit/verifier).

```bash
npm install @attestkit/react-native
cd ios && pod install
```

Requirements: React Native 0.88+ with the New Architecture, Android 7.0+ (API 24), iOS 15+ (or your React Native version's minimum, if higher).

```ts
import AttestKit from '@attestkit/react-native';

// Android: register once, then sign each sensitive request
const chain = await AttestKit.android.generateAttestedKey('device-key', challenge);
const signature = await AttestKit.android.signRequest('device-key', body, freshChallenge);

// iOS: register once, then sign each sensitive request
const keyId = await AttestKit.ios.generateKey();
const attestation = await AttestKit.ios.attestKey(keyId, challenge);
const assertion = await AttestKit.ios.generateAssertion(keyId, body, freshChallenge);
```

See the [React Native guide](https://github.com/sriharsha-y/attestkit/blob/main/docs/react-native.md) for the full register-then-sign flow, optional biometric or PIN keys, and error codes.

## License

Apache-2.0
