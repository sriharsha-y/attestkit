# attestkit_flutter example (EXAMPLE ONLY)

Registers the device with the [example server](../../../examples/server-node) and signs a request.

```bash
# 1. Android only: publish the native SDK locally
(cd ../../android && ./gradlew publishToMavenLocal)

# 2. Generate the platform folders (not committed)
flutter create --platforms=android,ios --org io.github.sriharshay .
```

Then:

- **Android:** in `android/build.gradle.kts`, add `mavenLocal()` to `allprojects.repositories`, and set `minSdk = 24` in `android/app/build.gradle.kts`.
- **iOS:** set `platform :ios, '14.0'` in `ios/Podfile`, enable the App Attest capability, and run on a real device.

```bash
flutter run
```

On the Android emulator the server is at `http://10.0.2.2:8080`. Hardware attestation needs a real device, so the emulator will fail at registration, which is expected.
