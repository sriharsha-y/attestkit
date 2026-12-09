# Releasing

All packages share one version (lockstep). Pushing a tag such as `v1.2.3` runs [`.github/workflows/release.yml`](../.github/workflows/release.yml), which publishes:

| Package | Registry | How |
|---|---|---|
| `@attestkit/verifier`, `@attestkit/react-native` | npm | Trusted publishing (OIDC, no token stored). Provenance is added automatically. |
| `io.github.sriharsha-y:attestkit-android` | Maven Central | Signed bundle uploaded to the Central Publisher API |
| `attestkit_flutter` | pub.dev | Automated publishing (OIDC) |
| `AttestKit` (Swift Package Manager, CocoaPods from git) | GitHub | The tag itself |

Every publish job runs in the protected `release` environment, so nothing is published until you approve the run. A registry that already has the version is skipped, so you can re-run a failed release safely.

## One-time setup

### 1. GitHub environment

In the repository settings, under **Environments**, create an environment named `release`:

- **Required reviewers:** add yourself, and click **Save protection rules**. As the only maintainer, leave **Prevent self-review** off, or you can't approve your own release. If a Release run's publish jobs start without asking for approval, this rule isn't in effect.
- **Deployment branches and tags:** allow only tags matching `v*`.
- **Environment secrets** for Maven Central:

| Secret | Value |
|---|---|
| `MAVEN_CENTRAL_USERNAME` | Username of a Central Portal **user token** (not your login) |
| `MAVEN_CENTRAL_PASSWORD` | Password of that user token |
| `MAVEN_SIGNING_KEY` | Output of `gpg --export-secret-keys --armor <key id>` |
| `MAVEN_SIGNING_KEY_PASSWORD` | The key's passphrase |

The signing key must be a primary key, not a signing subkey, and its public key must be on a key server Central supports (`keyserver.ubuntu.com`, `keys.openpgp.org` or `pgp.mit.edu`), for example `gpg --keyserver keyserver.ubuntu.com --send-keys <key id>`.

### 2. Maven Central

Verify the `io.github.sriharsha-y` namespace in the Central Portal. The workflow publishes with `publishingType=AUTOMATIC`, so a bundle that passes validation goes live without a further click.

### 3. npm

1. Create the `attestkit` organization on npm (the `@attestkit` scope).
2. Turn on two-factor authentication for your npm account (profile picture → **Account** → **Enable 2FA**; a security key or Touch ID works). npm refuses to publish from an account without it.
3. Publish `0.1.0` of both packages once by hand, during the [first release](#first-release). Trusted publishing is configured in each package's settings, which needs the package to exist.
4. In each package's **Settings → Trusted publisher**, add GitHub Actions with: owner `sriharsha-y`, repository `attestkit`, workflow `release.yml`, environment `release`. Tick **Allow npm publish** (the workflow runs `npm publish`; without it only `npm stage publish` is allowed). Leave **Allow npm dist-tag** off. These fields can't be edited later; to change them, delete the connection and add it again.
5. Under **Publishing access**, choose **Require two-factor authentication and disallow bypass 2fa tokens** and click **Update Package Settings**. Trusted publishing keeps working; leaked tokens can't publish.
6. A new connection shows **Pending validation** until CI publishes through it, and expires if that doesn't happen within about 2 days. If it expires before your next release, delete and re-add it shortly before tagging.

### 4. pub.dev

1. Publish `0.1.0` once by hand, during the [first release](#first-release). pub.dev only automates publishing of packages that already exist.
2. On the package's **Admin** tab, enable publishing from GitHub Actions with repository `sriharsha-y/attestkit` and tag pattern `v{{version}}`. Keep **Enable publishing from push events** on and **workflow_dispatch events** off (releases start from a tag push). Turn on **Require GitHub Actions environment** with the name `release`, and leave Google Cloud service account publishing off.

## First release

The React Native and Flutter packages need `attestkit-android` from Maven Central, so Maven goes first.

1. Make sure the `## 0.1.0` heading in `CHANGELOG.md` carries the release date (for example `## 0.1.0 (2026-12-20)`); if you change it, run `node scripts/version.mjs changelog`. Merge to `main`.
2. Tag and push:

   ```bash
   git checkout main && git pull
   git tag v0.1.0 && git push origin v0.1.0
   ```

3. In the **Actions** tab, open the Release run and approve the `release` deployment for **Maven Central**. Wait for the "Wait for Maven Central" job to pass; it waits until `repo1.maven.org` serves the POM.
4. The npm and pub.dev jobs then ask for approval. **Reject them**: their packages don't exist yet, so trusted publishing can't work. Instead, from the same `main` checkout, publish by hand:

   ```bash
   npm ci
   (cd packages/verifier-node && npm publish --access public)          # builds first (prepack)
   (cd packages/react-native && npm install && npm publish --access public)          # builds first (prepack)
   (cd packages/flutter && flutter pub publish --force)
   ```

   npm asks you to confirm with your second factor. For pub.dev, `--force` skips the "Do you want to publish?" prompt, which can hang without ever reading your answer (seen with FVM); review the file list in a `flutter pub publish --dry-run` first. With FVM, call the version's binary directly, for example `~/fvm/versions/3.50.2/bin/flutter pub publish --force`, rather than `fvm spawn` or `fvm use`, which would add `.fvm` files to the package folder.

5. Do the trusted-publishing setup for npm and pub.dev above.
6. Back in the Release run, choose **Re-run all jobs** (not "failed jobs", so the checks run again). Every registry now has 0.1.0, so the publish jobs are skipped and the GitHub release is created.

## Choosing the version

All packages share one version, so the release takes the **largest** bump any package needs. With Claude Code, `/release` works this out from the changes since the last tag and opens the release pull request (see `.claude/skills/release/SKILL.md`).

| Change since the last tag | Before 1.0 | From 1.0 |
|---|---|---|
| Breaking (below) | minor: 0.1.4 → 0.2.0 | major: 1.4.2 → 2.0.0 |
| New feature, backwards compatible | patch: 0.1.4 → 0.1.5 | minor: 1.4.2 → 1.5.0 |
| Bug or security fix, docs, CI only | patch | patch |

Before 1.0 the minor number acts as the major one. npm and pub.dev read `^0.1.0` as "below 0.2.0", so a 0.2.0 never reaches apps automatically, and 0.1.x patches always do.

A change is **breaking** when an app or server that works today could fail to build, fail to run, or reject genuine devices after upgrading:

- A public API is removed, renamed or changes signature, in any of: the verifier's exports (`packages/verifier-node/src/index.ts`), Kotlin (`packages/android/attestkit/src/main/java`), Swift (`packages/ios/Sources/AttestKit`), React Native (`packages/react-native/src/index.ts` and the TurboModule spec) or Flutter (`packages/flutter/lib`). Adding a parameter to a Kotlin data class or constructor breaks binary compatibility even when it has a default.
- An error code is removed or renamed, or an existing failure now reports a different code.
- The binding convention or any wire format changes (`body ‖ challenge`, encodings, signature format), so apps and servers on different versions disagree.
- A default verifier policy now rejects genuine devices or apps that it accepted before. Rejecting input that should never have passed (forged, malformed or attacker-chosen) is a security fix, not a breaking change; say so in the changelog.
- A minimum goes up: Node.js `engines`, Android `minSdk`, `compileSdk` or Kotlin/AGP needed by apps, the iOS deployment target, the React Native peer range, or the Dart/Flutter SDK constraint.
- A package name, Maven coordinate or import path changes.

When unsure, call it breaking: a version bump that is too big costs little, and one that is too small breaks someone's build.

## Every later release

1. On a branch, set the version everywhere:

   ```bash
   node scripts/version.mjs set 0.2.0
   ```

2. Add a `## 0.2.0 (YYYY-MM-DD)` section at the top of `CHANGELOG.md`, then run `node scripts/version.mjs changelog` to copy it to the Flutter package.
3. Open a pull request. CI checks that every version matches. Merge it.
4. Check `main` before tagging, because a pushed tag can't be deleted or moved:

   ```bash
   git checkout main && git pull
   node scripts/version.mjs check v0.2.0 --release
   ```

5. Tag the merge commit on `main` and push the tag:

   ```bash
   git tag v0.2.0 && git push origin v0.2.0
   ```

6. In the **Actions** tab, open the Release run and approve each pending `release` deployment. Expect up to three prompts: Maven Central first; then, once Maven Central serves the new Android SDK, npm and, a little later, pub.dev (its publish step waits for its own validation and packaging jobs).

The workflow first checks that the tag is on `main`, that every package has the tag's version, that `CHANGELOG.md` has a dated section for it, and that the Node build and tests pass. It then publishes to Maven Central, waits until Maven Central serves the Android SDK, publishes npm and pub.dev (the npm tarballs are built in a separate job without publish rights, then published as-is with scripts disabled), and, when every publish job has succeeded or been skipped, creates the GitHub release from the `CHANGELOG.md` section.

**Re-running a failed release.** Use **Re-run all jobs**; registries that already serve the version are skipped. Maven Central is checked on `repo1.maven.org`, which can lag behind a successful publish. Before re-running after the Maven job ran, check the [Central deployments page](https://central.sonatype.com/publishing/deployments): if the version is already published, wait until `repo1.maven.org` serves its POM, or a re-run will upload it again and fail.
