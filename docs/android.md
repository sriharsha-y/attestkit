# Android guide (Kotlin)

Requirements: Android 7.0 (API 24)+. Play Integrity needs Google Play services and a Google Cloud project linked in Play Console.

```kotlin
dependencies {
    implementation("io.github.sriharsha-y:attestkit-android:0.1.0")
}
```

Until the first release is on Maven Central, build it locally: `cd packages/android && ./gradlew publishToMavenLocal`, and add `mavenLocal()` to your repositories.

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

- `timeoutSeconds = 0`: every signature needs a fresh prompt. `N`: any authentication in the last N seconds unlocks the key.
- The rule is fixed at creation and is visible to your server in the attestation (`result.userAuth`).
- A key has one rule; apps wanting both silent and confirmed signing create two keys.
- `promptInfo(...)` builds the prompt from the `UserAuthentication` you pass: use the same value as at key creation (the PIN is offered only if it allows it, on Android 11+).
- `signWithPrompt` must run while the activity is resumed; for time-window keys it prompts only when the window has expired.

## Errors

All failures throw `AttestKitException` with a `code` from `AttestKitErrorCode` (`KEY_NOT_FOUND`, `USER_CANCELLED`, `PLAY_INTEGRITY_FAILED`, ...).

## Testing

- Use real devices. Emulators don't produce hardware-backed attestations.
- An old phone with an unlocked bootloader is useful to confirm your server rejects it.
- Play Integrity: upload to an internal testing track so the APK is recognized; Play Console can also force test verdicts.
