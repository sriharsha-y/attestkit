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

The CI workflow `.github/workflows/ci.yml` performs the same steps to check that the module builds.
