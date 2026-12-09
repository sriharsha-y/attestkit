#!/usr/bin/env bash
# Checks the Android SDK's Maven Central bundle against Central's requirements:
# a POM with name, description, url, licenses, developers and scm; sources and
# javadoc jars; .md5 and .sha1 for every file; and, with --signed, a .asc
# signature for every file.
#
#   scripts/check-maven-bundle.sh <bundle-dir> <version> [--signed]
set -euo pipefail

dir=$1 version=$2 signed=${3:-}
base="$dir/io/github/sriharsha-y/attestkit-android/$version"
name="attestkit-android-$version"
status=0

need() { [[ -f "$1" ]] || { echo "missing: ${1#"$dir"/}"; status=1; }; }

for f in "$name.pom" "$name.aar" "$name-sources.jar" "$name-javadoc.jar" "$name.module"; do
  need "$base/$f"
  need "$base/$f.md5"
  need "$base/$f.sha1"
  if [[ $signed == --signed ]]; then
    need "$base/$f.asc"
    need "$base/$f.asc.md5"
    need "$base/$f.asc.sha1"
  fi
done

pom="$base/$name.pom"
if [[ -f $pom ]]; then
  for tag in '<name>' '<description>' '<url>' '<licenses>' '<developers>' '<scm>' '<connection>' '<developerConnection>'; do
    grep -q "$tag" "$pom" || { echo "POM lacks $tag"; status=1; }
  done
fi

[[ $status == 0 ]] && echo "bundle OK: $base"
exit $status
