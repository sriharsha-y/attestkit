# Contributing to AttestKit

Thanks for helping. A few ground rules keep a security project trustworthy.

## Principles

- **Write from the official docs.** Implementations follow Google's and Apple's published specifications. Link the spec in your pull request.
- **Security checks need tests.** Every check in a verifier needs a test that proves a bad input is rejected.
- **Keep the binding convention identical everywhere:** `clientData = UTF-8(body) || challengeBytes`. See [how it works](docs/how-it-works.md#binding).
- **iOS core is copied into the wrappers.** After changing `packages/ios/Sources/AttestKit`, run `node scripts/sync-ios-core.mjs` (CI checks it).
- **Examples stay examples.** Anything that lowers security for testing sits behind an explicit, off-by-default flag.

## Layout

```
packages/android        Kotlin library (Gradle)
packages/ios            Swift sources (Package.swift and AttestKit.podspec are at the repo root)
packages/react-native   TurboModule wrapper
packages/flutter        Flutter plugin (attestkit_flutter)
packages/verifier-node  Server verifier (TypeScript)
examples/server-node    Example server (EXAMPLE ONLY)
docs/                   Guides
```

## Building and testing

```bash
# Server verifier + example server
npm install && npm run build && npm test

# Android
cd packages/android && ./gradlew :attestkit:testDebugUnitTest :attestkit:assembleRelease

# iOS (macOS)
swift build && swift test             # macOS host
xcodebuild -scheme AttestKit -destination 'generic/platform=iOS' build

# Flutter
cd packages/flutter && flutter analyze && flutter test
```

## Pull requests

- One topic per pull request, with a clear description and spec links.
- Update docs and `CHANGELOG.md` when behaviour changes.
- Security issues go through [SECURITY.md](SECURITY.md), not pull requests.
- CI runs only the jobs your changed files need (see `scripts/ci-changes.sh`); Markdown-only changes run none. The **CI passed** check sums them up.

## Versions and releases

All packages share one version. Don't edit versions by hand: `node scripts/version.mjs set <version>` updates every manifest, and CI checks they agree. Releases are tag-driven and need maintainer approval; see [docs/releasing.md](docs/releasing.md).
