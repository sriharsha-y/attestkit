# Server guide (Node.js)

```bash
npm install @attestkit/verifier
npm install google-auth-library   # only for Play Integrity
```

## Trusted roots

```bash
cd packages/verifier-node && npm run fetch-roots
```

Compare the printed fingerprints with [Google's key attestation page](https://developer.android.com/privacy-and-security/security-key-attestation) and [Apple's certificate authority page](https://www.apple.com/certificateauthority/), then ship the files with your service. Trust every current Google root.

## Challenges

```ts
import { issueChallenge, consumeChallenge } from '@attestkit/verifier';

const c = await issueChallenge(store); // send { challengeId: c.id, challenge: c.value.toString('base64url') }
const challenge = await consumeChallenge(store, challengeId); // single use; throws if unknown, used or expired
```

Implement `ChallengeStore` over Redis (`SET` with expiry, `GETDEL` to consume) or a database.

## Android: register and verify

```ts
const revocation = new CachedRevocationList();
const r = verifyAndroidKeyAttestation({
  certificateChain, challenge, trustedRoots,
  packageName: 'com.example.app',
  signingCertDigests: ['AA:BB:...'],
  revocationList: await revocation.get(),
});
// store r.publicKeyPem; r.userAuth tells you whether the key needs biometrics

verifyDeviceSignature({ publicKeyPem, data: buildClientData(body, challenge), signature });
```

## Android: Play Integrity

```ts
const getAccessToken = await googleAccessTokenProvider();
const payload = await decodePlayIntegrityToken(token, { packageName, getAccessToken });
const expectedRequestHash = sha256(buildClientData(body, challenge)).toString('base64url');
const decision = evaluatePlayIntegrity(payload, { packageName, expectedRequestHash });
```

## iOS: register and verify

```ts
const a = verifyAppAttestAttestation({ attestation, keyId, challenge, teamId, bundleId, appleRoot });
// store a.publicKeyPem, counter 0 and a.environment; keep a.receipt for the fraud metric

const { counter } = verifyAppAttestAssertion({
  assertion, clientData: buildClientData(body, challenge),
  publicKeyPem, previousCounter, teamId, bundleId,
  developmentKey: storedEnvironment === 'development',
});
// store counter
```

On iOS 27 and later, Apple adds the app's launch validation category and bundle version to the authenticator data; both results expose them as `extensions`. By default the verifier accepts TestFlight (2) and App Store (4) builds, plus development signing (3) when development is allowed, and rejects categories 0 and 7–9 always. Set `validationCategories: { allowed: [...] }` to change the list, or `required: true` to reject devices that don't send a category (older OS versions don't).

## Errors

Every verification failure throws `AttestKitError` with a stable `code` (see `src/errors.ts`), except `evaluatePlayIntegrity`, which returns `{ ok, reasons }`.
