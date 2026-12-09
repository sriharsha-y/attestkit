#!/usr/bin/env bash
# Decides which CI jobs a change needs. Reads changed file paths on stdin,
# one per line, and prints `name=true|false` lines for $GITHUB_OUTPUT.
#
#   git diff --name-only HEAD^1 HEAD | scripts/ci-changes.sh
#   scripts/ci-changes.sh --all        # everything (pushes to main, manual runs)
#
# Markdown and licence files never trigger a job: they don't affect any build.
set -euo pipefail

node=false android=false ios=false rn=false flutter=false

if [[ "${1:-}" == "--all" ]]; then
  node=true android=true ios=true rn=true flutter=true
else
  while IFS= read -r f; do
    [[ -z "$f" ]] && continue
    case "$f" in
      *.md | LICENSE | */LICENSE) continue ;;
    esac
    case "$f" in
      # CI itself changed: run everything.
      .github/workflows/* | scripts/ci-changes.sh)
        node=true android=true ios=true rn=true flutter=true ;;
      # The version check and the sync check run in the Node job.
      scripts/version.mjs | scripts/sync-ios-core.mjs) node=true ;;
      package.json | package-lock.json | packages/verifier-node/* | examples/server-node/*) node=true ;;
      packages/android/* | scripts/check-maven-bundle.sh) android=true ;;
      # The iOS core is copied into both wrappers: rebuild them, and run the sync check (Node job).
      packages/ios/* | Package.swift | AttestKit.podspec) ios=true node=true rn=true flutter=true ;;
      packages/react-native/*) rn=true ;;
      packages/flutter/*) flutter=true ;;
    esac
  done
fi

# Example apps compile the wrapper and, on Android, the Android SDK from mavenLocal.
flutter_android=false rn_android=false
if [[ $flutter == true || $android == true ]]; then flutter_android=true; fi
if [[ $rn == true || $android == true ]]; then rn_android=true; fi

echo "node=$node"
echo "android=$android"
echo "ios=$ios"
echo "rn=$rn"
echo "flutter=$flutter"
echo "flutter_android=$flutter_android"
echo "flutter_ios=$flutter"
echo "rn_android=$rn_android"
echo "rn_ios=$rn"
