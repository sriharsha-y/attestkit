# @attestkit/react-native example (EXAMPLE ONLY)

Registers the device with the [example server](../../../examples/server-node) and signs a request. Only `App.tsx` is committed; generate the native project around it:

```bash
# Android only: publish the native SDK locally
(cd ../../android && ./gradlew publishToMavenLocal)

npx @react-native-community/cli@latest init AttestKitExample --version 0.88.2 --skip-git-init
cd AttestKitExample
npm install ../..            # @attestkit/react-native from this repo
cp ../App.tsx ./App.tsx
```

Then:

- **Android:** add `mavenLocal()` to the repositories in `android/build.gradle`, then `npx react-native run-android`.
- **iOS:** `cd ios && pod install`, enable the App Attest capability, and run on a real device (`npx react-native run-ios --device`).

**Example server settings for an Android debug build:** set `ANDROID_PACKAGE_NAME=com.attestkitexample` and `ANDROID_SIGNING_CERT_SHA256` to the digest of the project's own debug key (React Native signs debug builds with `android/app/debug.keystore`, not `~/.android/debug.keystore`): `keytool -list -v -keystore android/app/debug.keystore -alias androiddebugkey -storepass android` (the `SHA256:` line).

**Reaching the server:**
- **Real Android device over USB:** run `adb reverse tcp:8080 tcp:8080` and change the server URL in the app to `http://127.0.0.1:8080`.
- **Android emulator:** the default `http://10.0.2.2:8080` reaches the server, but hardware attestation needs a real device, so registration will fail, which is expected.

The CI workflow `.github/workflows/ci.yml` performs the same steps to check that the module builds.
