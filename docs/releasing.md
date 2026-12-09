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

- **Required reviewers:** add yourself. As the only maintainer, leave **Prevent self-review** off, or you can't approve your own release.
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
2. Publish `0.1.0` of both packages once by hand (see [First release](#first-release)). Trusted publishing is configured in each package's settings, which needs the package to exist.
3. In each package's **Settings → Trusted publishing**, add GitHub Actions with: owner `sriharsha-y`, repository `attestkit`, workflow `release.yml`, environment `release`.

### 4. pub.dev

1. Publish `0.1.0` once by hand. pub.dev only automates publishing of packages that already exist.
2. On the package's **Admin** tab, enable publishing from GitHub Actions with repository `sriharsha-y/attestkit` and tag pattern `v{{version}}`. Turn on **Require GitHub Actions environment** with the name `release`.

## First release

1. Set the date on the `## 0.1.0` heading in `CHANGELOG.md` (for example `## 0.1.0 (2026-12-20)`), run `node scripts/version.mjs changelog`, and merge that to `main`.
2. From an up-to-date `main`, publish the npm and pub.dev packages by hand:

   ```bash
   npm ci && npm run build --workspace @attestkit/verifier
   (cd packages/verifier-node && npm publish --access public)
   (cd packages/react-native && npm install && npm run build && npm publish --access public)
   (cd packages/flutter && flutter pub publish)
   ```

3. Do the trusted-publishing setup for npm and pub.dev above.
4. Tag and push: `git tag v0.1.0 && git push origin v0.1.0`. The workflow skips npm and pub.dev (already published), publishes to Maven Central after your approval, and creates the GitHub release.

## Every later release

1. On a branch, set the version everywhere:

   ```bash
   node scripts/version.mjs set 0.2.0
   ```

2. Add a `## 0.2.0 (YYYY-MM-DD)` section at the top of `CHANGELOG.md`, then run `node scripts/version.mjs changelog` to copy it to the Flutter package.
3. Open a pull request. CI checks that every version matches. Merge it.
4. Tag the merge commit on `main` and push the tag:

   ```bash
   git checkout main && git pull
   git tag v0.2.0 && git push origin v0.2.0
   ```

5. In the **Actions** tab, open the Release run and approve each pending `release` deployment. Expect two prompts: one for Maven Central and npm, and a later one for pub.dev, whose publish step waits for its own validation and packaging jobs.

The workflow first checks that the tag is on `main`, that every package has the tag's version, that `CHANGELOG.md` has a dated section for it, and that the Node build and tests pass. It then publishes and, when every publish job has succeeded or been skipped, creates the GitHub release from the `CHANGELOG.md` section.

**Re-running a failed release.** Re-run the workflow from the Actions tab; registries that already serve the version are skipped. Maven Central is checked on `repo1.maven.org`, which can lag behind a successful publish. Before re-running after the Maven job ran, check the [Central deployments page](https://central.sonatype.com/publishing/deployments): if the version is already published, wait until `repo1.maven.org` serves its POM, or a re-run will upload it again and fail.

The React Native and Flutter Android code depends on `attestkit-android` from Maven Central. Maven Central can take a while to serve a new version after publishing, so for a short time after a release, Android builds of the new wrapper version may fail to resolve it.
