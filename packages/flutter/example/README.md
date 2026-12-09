# attestkit_flutter example (EXAMPLE ONLY)

Registers the device with the [example server](../../../examples/server-node) and signs a request.

Needs Flutter 3.47 or later (the example uses `package:material_ui`).

```bash
# Generate the platform folders (not committed)
flutter create --platforms=android,ios --org io.github.sriharshay .
```

Then:

- **Android:** set `minSdk = 24` in `android/app/build.gradle.kts`. To try unreleased Android SDK changes, run `(cd ../../android && ./gradlew publishToMavenLocal)` and add `mavenLocal()` to `allprojects.repositories` in `android/build.gradle.kts`.
- **iOS:** set the Runner target's iOS deployment target to 15.0 (and `platform :ios, '15.0'` in `ios/Podfile` if the project uses CocoaPods), enable the App Attest capability, and run on a real device.

```bash
flutter run
```

On the Android emulator the server is at `http://10.0.2.2:8080`. Hardware attestation needs a real device, so the emulator will fail at registration, which is expected.
