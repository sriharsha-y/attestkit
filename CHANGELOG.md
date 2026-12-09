# Changelog

## 0.1.1 (2026-12-09)

Fixes from a security and correctness audit.

- React Native: the npm package now includes the compiled `lib/` folder. 0.1.0 was published without it, so TypeScript imports failed with TS2307.
- Node.js verifier:
  - CommonJS code can now `require()` the package (Node 22.12+).
  - `verifyDeviceSignature` accepts only EC P-256 keys.
  - After a failed revocation-list refresh, the cached list is served for `retryAfterMs` (default 1 minute) instead of retrying on every call.
  - Non-JSON or empty Play Integrity responses report `UPSTREAM_ERROR`.
- Android SDK:
  - Time-window keys created with `allowDeviceCredential` now offer the PIN on every Android version, not only Android 11+.
  - Biometric prompts run one at a time, so a double tap no longer leaves a call waiting forever.
  - A prompt whose activity closes ends with `ACTIVITY_UNAVAILABLE`.
  - Key-generation errors include the platform's reason.
  - The published POM requires `kotlin-stdlib` 2.1.21 instead of 2.3.21, so apps on older Kotlin compilers keep working.
  - New `promptInfoForKey`.
- iOS SDK: an empty `reason` throws `INVALID_INPUT` instead of crashing the app.
- Release pipeline: npm packages are built in a job without publish rights, then published as-is. Third-party actions are pinned by commit, and the Gradle distribution is checksum-verified.
- Docs: server-side handling of the iOS user-auth key, and lessons from the first release in `docs/releasing.md`.

## 0.1.0 (2026-12-09)

- Node.js verifier: Android Key Attestation, Play Integrity decode and policy, App Attest attestation and assertion, challenge store, device signatures, fraud metric receipt exchange.
- Android SDK: Play Integrity standard requests, attested keys (TEE / StrongBox), request signing, optional user-auth keys with BiometricPrompt.
- iOS SDK: App Attest client, optional user-auth Secure Enclave key, Objective-C facade.
- React Native TurboModule and Flutter plugin wrapping the native SDKs.
- Example Node.js server (example only).
