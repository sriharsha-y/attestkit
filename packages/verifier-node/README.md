# @attestkit/verifier

Server-side verification for **Google Play Integrity**, **Android Key Attestation** and **Apple App Attest** in Node.js / TypeScript. Part of [AttestKit](https://github.com/sriharsha-y/attestkit). Requires Node.js 22.12 or later. It is an ES module; CommonJS code can `require()` it (Node 22.12+), and TypeScript needs 5.8+ with `module` set to `nodenext` or `node20` to type-check that.

The mobile SDKs only *produce* proofs. This package is where trust is decided, so run it on your server, never on the device.

```bash
npm install @attestkit/verifier
# only if you decode Play Integrity tokens:
npm install google-auth-library
```

## What it checks

| Function | Checks |
|---|---|
| `verifyAndroidKeyAttestation` | Chain signatures up to a trusted Google root, validity dates, revocation list, challenge, security level (TEE/StrongBox), verified boot, locked bootloader, optional patch level, package name, signing certificate. Returns the attested public key and any user-auth rule. |
| `verifyDeviceSignature` | ECDSA P-256 signature made later with that attested key. |
| `decodePlayIntegrityToken` + `evaluatePlayIntegrity` | Google decodes the token; your policy then checks request details first (package, requestHash/nonce, freshness), then app recognition, signing digest, device labels and licence. |
| `verifyAppAttestAttestation` | Chain to Apple's App Attestation root, nonce, key ID, app ID (Team ID + bundle ID), counter 0, environment. Returns the public key and receipt. |
| `verifyAppAttestAssertion` | Signature, app ID and an increasing counter. Returns the new counter to store. |
| `issueChallenge` / `consumeChallenge` | Single-use, expiring challenges behind a `ChallengeStore` interface. |
| `refreshFraudMetricReceipt` | Apple's fraud metric receipt exchange (304 and 404 handled). |

Every verification failure throws `AttestKitError` with a stable `code`. The one exception is `evaluatePlayIntegrity`, which returns `{ ok, reasons }` so you can choose to step up instead of deny.

## Binding convention

All AttestKit SDKs bind a proof to a request the same way:

```
clientData = UTF-8(body) || challengeBytes
```

- Android signature: sign `clientData` (SHA256withECDSA).
- Play Integrity: `requestHash = base64url(SHA-256(clientData))`.
- App Attest assertion: `clientDataHash = SHA-256(clientData)`.
- App Attest attestation and key attestation: the raw challenge (App Attest hashes it: `SHA-256(challenge)`).

Use `buildClientData(body, challenge)` on the server to rebuild it from the body you received and the challenge you stored.

## Trusted roots

This package does not bundle root certificates. Run `npx attestkit-fetch-roots ./roots`, compare the printed fingerprints with Google's and Apple's published values, then load the files from your deployment. For Android, trust **every** current Google root: Google added an ECDSA P-384 root that signs chains from February 2026, and the older RSA roots must stay trusted for existing devices.

## Notes on the checks

- **Old Android devices:** following Google's guidance, chains that end at the original RSA root (`SERIALNUMBER=f92009e853b6b045`) and have no Remote Key Provisioning extension are accepted even if expired (pre-2021 devices); revocation is still checked. Remote Key Provisioning chains always have their validity checked.
- **Revocation:** `CachedRevocationList` refreshes per Google's `Cache-Control` header and refuses to serve a copy older than `maxStaleMs` (24 h by default).
- **App Attest launch validation category** (iOS 27+): categories 0 and 7–9 are always rejected; by default only 2 (TestFlight) and 4 (App Store) are accepted, plus 3 (development signing) for development keys. Older OS versions don't send it; set `validationCategories.required` to insist.
- **Android app checks:** the package name and signing certificate are software-enforced data that Android vouches for only on a locked, verified device. If you relax `allowedBootStates` or `requireLockedBootloader`, check `appIdTrusted` in the result.
- **Android chain layout:** the attestation extension must be on the leaf certificate, which is how AttestKit's SDKs create keys. Chains from app-provided attestation keys (`ATTEST_KEY`) are rejected.
- **Play Integrity test responses** (`testingDetails.isTestingResponse`, configured for testers in Play Console) are rejected unless `allowTestingResponses` is set.
- **Not implemented yet:** verifying the App Attest receipt's signature (Apple asks servers to verify and store it) and checking the app's bundle version. macOS App Attest keys are rejected, because they need extra checks this library doesn't do.

## Production notes

- Back `ChallengeStore` with Redis (`GETDEL`) or a database; the in-memory store is for tests and examples.
- Pass a real revocation list (`new CachedRevocationList()`); `false` is for tests only.
- Store the App Attest counter after every successful assertion with a compare-and-set (`UPDATE … SET counter = :new WHERE counter = :previous`), so two parallel assertions can't both pass.
- See the [production checklist](https://github.com/sriharsha-y/attestkit/blob/main/docs/production-checklist.md).
