# attestkit_flutter example (EXAMPLE ONLY)

Registers the device with the [example server](../../../examples/server-node) and signs a request.

Needs Flutter 3.47 or later (the example uses `package:material_ui`).

```bash
# Generate the platform folders (not committed)
flutter create --platforms=android,ios --org io.github.sriharshay .
```

Then:

- **Android:**
  - Set `minSdk = 24` in `android/app/build.gradle.kts`.
  - The example server uses plain HTTP, which Android 9+ blocks by default. Add `<application android:usesCleartextTraffic="true"/>` to `android/app/src/debug/AndroidManifest.xml` (debug builds only).
  - For user-auth keys (`signRequestWithPrompt`), change `MainActivity` in `android/app/src/main/kotlin/...` to extend `FlutterFragmentActivity` instead of `FlutterActivity`. The biometric prompt needs it.
  - To try unreleased Android SDK changes, run `(cd ../../android && ./gradlew publishToMavenLocal)` and add `mavenLocal()` to `allprojects.repositories` in `android/build.gradle.kts`.
- **iOS:** set the Runner target's iOS deployment target to 15.0 (and `platform :ios, '15.0'` in `ios/Podfile` if the project uses CocoaPods), enable the App Attest capability, and run on a real device.

```bash
flutter run
```

**Example server settings for an Android debug build:** set `ANDROID_PACKAGE_NAME=io.github.sriharshay.attestkit_flutter_example` and `ANDROID_SIGNING_CERT_SHA256` to your debug key's digest, from `keytool -list -v -keystore ~/.android/debug.keystore -alias androiddebugkey -storepass android` (the `SHA256:` line).

**Reaching the server:**
- **Real Android device over USB:** run `adb reverse tcp:8080 tcp:8080` and use `http://127.0.0.1:8080`. No Wi-Fi or firewall setup is needed.
- **Android emulator:** use `http://10.0.2.2:8080`. Hardware attestation needs a real device, so the emulator will fail at registration, which is expected.
