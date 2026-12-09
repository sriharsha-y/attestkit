---
name: release
description: Prepare an AttestKit release. Recommends the version bump (major, minor or patch) from the changes since the last tag, opens the release pull request, watches its CI, and after the merge gives the exact tag commands. Never tags, merges or publishes.
argument-hint: "[version, e.g. 0.1.2 (optional; recommended from the changes if omitted)]"
disable-model-invocation: true
---

# Release AttestKit

The user asked to release, optionally with a version: `$ARGUMENTS`.

`docs/releasing.md` is the source of truth for the process and the versioning policy ("Choosing the version"). Read it first and follow it where this file is less specific.

## Hard rules

- Never push a tag, merge a pull request, publish to a registry, or approve a deployment. Those are the user's. Tags can't be deleted or moved (repository ruleset), so a wrong tag is permanent.
- Never edit `CHANGELOG.md` sections of versions that were already released.
- Stop and report if the working tree is dirty, `main` can't fast-forward, or `gh` isn't authenticated.

## 1. Recommend the version

1. `git checkout main && git pull --ff-only`. Find the last release: `git describe --tags --abbrev=0 --match 'v[0-9]*'`. Call it `$LAST`.
2. If `$LAST..HEAD` has no commits, say there is nothing to release and stop.
3. Collect the changes: `git log --oneline $LAST..HEAD`, `git diff --stat $LAST..HEAD`, and the diffs of these surfaces:
   - Verifier API: `packages/verifier-node/src/` (start with `src/index.ts`), `packages/verifier-node/package.json` (`exports`, `engines`, dependencies).
   - Android: `packages/android/attestkit/src/main/java/`, `packages/android/attestkit/build.gradle.kts` (`minSdk`, `compileSdk`, Kotlin settings, `api` dependencies), `packages/android/build.gradle.kts`.
   - iOS: `packages/ios/Sources/AttestKit/`, `Package.swift`, `AttestKit.podspec` (deployment targets).
   - React Native: `packages/react-native/src/` (the JS API and the TurboModule spec), `packages/react-native/package.json` (peer ranges).
   - Flutter: `packages/flutter/lib/`, `packages/flutter/pubspec.yaml` (SDK constraints).
   - Error codes: `packages/verifier-node/src/errors.ts`, `AttestKitException.kt`, `AttestKitError.swift`, and the error tables in `docs/`.
   - Wire format: the binding convention (`buildClientData` and the clients' `Binding`), encodings, signature formats.
4. Classify every change as breaking, feature or fix, using the definitions in `docs/releasing.md` → "Choosing the version". Look at the code, not only the commit messages. In particular:
   - A removed or renamed public symbol, a changed signature, or a new constructor parameter on a public Kotlin class is breaking.
   - A new public function, type, option or error code is a feature.
   - A stricter default is breaking only if it rejects genuine apps or devices that passed before. If it only rejects forged or malformed input, it's a security fix.
5. Apply the table: before 1.0, breaking → minor, everything else → patch. From 1.0, breaking → major, feature → minor, fix → patch. The release takes the largest bump any package needs.
6. Show the user:
   - The recommended version, and the bump type in plain words ("patch: fixes and backwards-compatible additions only").
   - A short table: change → surface → classification → evidence (file and symbol).
   - Anything you were unsure about, and which way you leaned (when unsure, breaking).
   - If `$ARGUMENTS` gave a version that disagrees, say so and why, and ask which to use. Use AskUserQuestion with the recommended version first.

Wait for the user to confirm the version before continuing.

## 2. Prepare the release pull request

With the confirmed version `X.Y.Z`:

1. `git checkout -b release/X.Y.Z`
2. `node scripts/version.mjs set X.Y.Z`. This updates every manifest, the install snippets in `docs/` and the README status line.
3. Add `## X.Y.Z (YYYY-MM-DD)` at the top of `CHANGELOG.md`, using today's date unless the user gave one. Write it for app and server developers: one line per user-visible change, grouped by package, and say "breaking" with the migration step where something breaks. Match the style of the previous section. Then run `node scripts/version.mjs changelog`.
4. Run `node scripts/version.mjs check vX.Y.Z --release`, then the verifier tests (`cd packages/verifier-node && npx vitest run`). Fix any failure before going on.
5. Commit everything as `Release X.Y.Z`, push, and open the pull request with `gh pr create`. The body lists the bump type with its reasoning, the files `version.mjs` touched, and the steps that follow the merge (section 3).
6. Watch CI with `gh run watch`. If a macOS job ends `cancelled` because no runner picked it up (its annotations say "not acquired"), re-run it with `gh run rerun <run> --failed`, up to three times. Never re-run a real failure: report it with the log.
7. Show the user the pull request link and the changelog section, and ask them to review the changelog and merge.

## 3. After the user says the PR is merged

1. `git checkout main && git pull --ff-only`, then `node scripts/version.mjs check vX.Y.Z --release`. If it fails, stop and explain: tagging now would leave a dead tag.
2. Remind the user that npm trusted publishing needs a validated connection. A connection still marked "Pending validation" expires about 2 days after it's added (see `docs/releasing.md`), so re-add it if needed before tagging.
3. Give the user the commands to run themselves:

   ```bash
   git tag vX.Y.Z && git push origin vX.Y.Z
   ```

4. Tell them what to expect: the Release run asks for up to three approvals in the Actions tab (Maven Central first, then npm, then pub.dev once Maven Central serves the Android SDK). Offer to watch the run once it's started.
