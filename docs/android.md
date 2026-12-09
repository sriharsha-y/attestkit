# Android guide (Kotlin)

Requirements: Android 7.0 (API 24)+. Play Integrity needs Google Play services and a Google Cloud project linked in Play Console.

```kotlin
dependencies {
    implementation("io.github.sriharsha-y:attestkit-android:0.1.0")
}
```

## 1. Register the device (key attestation)

```kotlin
val keys = KeyAttestationClient()

// challenge: base64url string from your server's /challenge endpoint
val key = withContext(Dispatchers.IO) {
    keys.generateAttestedKey(
        alias = "device-key",
        challenge = Binding.decodeChallenge(challenge),
        options = KeyOptions(preferStrongBox = true),
    )
}
// Send key.certificateChain (each as Base64Url.encodeStandard(it)) to your server.
```

The server verifies the chain (`verifyAndroidKeyAttestation`) and stores the public key against the user. StrongBox is used when available, with automatic fallback to the TEE. Key creation can be slow on StrongBox and low-end devices: run it off the main thread.

## 2. Sign each sensitive request

```kotlin
val signature = keys.signRequest("device-key", body, Binding.decodeChallenge(freshChallenge))
// Send body, Base64Url.encodeStandard(signature) and the challenge id.
```

`body` must be exactly the string you send. The server rebuilds `body ‖ challenge` and checks the signature with `verifyDeviceSignature`.

## 3. Optional: Play Integrity

```kotlin
val integrity = PlayIntegrityClient(context)
integrity.prepare(cloudProjectNumber = 123456789012L) // once, e.g. at app start
val token = integrity.requestToken(body, Binding.decodeChallenge(freshChallenge))
```

The token's `requestHash` binds `body ‖ challenge`. Your server decodes it with Google and calls `evaluatePlayIntegrity`. Use it where a verdict from outside your app is worth the quota, for example login and high-value actions.

`prepare` times out after a minute and Google limits it to 5 calls per minute per app instance, so call it once rather than before each request. `requestToken` retries Google's transient errors three times (1 s, 2 s, 4 s); for background work pass a longer `retryBaseDelayMs` (Google suggests starting at 5 s). Failures carry Google's error code in `AttestKitException.playIntegrityErrorCode`. `CANNOT_BIND_TO_SERVICE` (-9) isn't retried: Google advises asking the user to update the Play Store.

## Optional: require a fingerprint or PIN before signing

```kotlin
keys.generateAttestedKey(
    "confirm-key",
    challengeBytes,
    KeyOptions(userAuthentication = UserAuthentication(timeoutSeconds = 0)),
)

val auth = UserAuthentication(timeoutSeconds = 0)
val signature = keys.signWithPrompt(
    activity, "confirm-key", Binding.clientData(body, challengeBytes),
    keys.promptInfo(title = "Confirm", subtitle = null, cancelText = "Cancel", auth = auth),
)
```

- The device needs a secure lock screen, and an enrolled biometric unless `allowDeviceCredential` is set. Check `BiometricManager.canAuthenticate(...)` before creating the key.
- `timeoutSeconds = 0`: every signature needs a fresh prompt. `N`: any authentication in the last N seconds unlocks the key.
- `invalidateOnNewBiometric` (default true) applies only to every-use keys (`timeoutSeconds = 0`); Android ignores it for time-window keys. An invalidated key fails with `KEY_INVALIDATED`: create and register a new one.
- The rule is fixed at creation and is visible to your server in the attestation (`result.userAuth`).
- A key has one rule; apps wanting both silent and confirmed signing create two keys.
- `promptInfo(...)` builds the prompt from the `UserAuthentication` you pass: use the same value as at key creation. With `allowDeviceCredential`, the PIN is offered for every-use keys on Android 11+, and for time-window keys on every version (below Android 11 the prompt also accepts weak biometrics; if one is used, signing fails with `USER_AUTH_FAILED`). `promptInfoForKey(alias, ...)` does the same, reading the timeout from the key.
- `signWithPrompt` must run while the activity is resumed; for time-window keys it prompts only when the window has expired. Calls run one at a time: a second call (for example from a double tap) waits until the first prompt finishes.

## Errors

All failures throw `AttestKitException` with a `code` from `AttestKitErrorCode`:

| Code | Meaning |
|---|---|
| `INVALID_INPUT` | Bad argument, for example a challenge that isn't 1–128 bytes. |
| `PLAY_INTEGRITY_NOT_PREPARED` | `requestToken` was called before `prepare`. |
| `PLAY_INTEGRITY_FAILED` | Google returned an error; see `playIntegrityErrorCode`. |
| `KEY_GENERATION_FAILED` | The Keystore couldn't create the key (or is unavailable). |
| `KEY_NOT_FOUND` | No key with that alias. |
| `KEY_INVALIDATED` | The key can no longer be used (for example, biometrics changed). Register a new key. |
| `USER_AUTH_REQUIRED` | The key needs a prompt; call `signWithPrompt`. |
| `USER_AUTH_FAILED` | The prompt failed, or its options don't match the key's rule. |
| `USER_CANCELLED` | The user dismissed the prompt. |
| `ACTIVITY_UNAVAILABLE` | A prompt was needed but the activity isn't in the foreground, or the activity was closed while the prompt was showing. |
| `SIGNING_FAILED` | The Keystore couldn't sign. |

## Testing

- Use real devices. Emulators don't produce hardware-backed attestations.
- An old phone with an unlocked bootloader is useful to confirm your server rejects it.
- Play Integrity: upload to an internal testing track so the APK is recognized; Play Console can also force test verdicts.
