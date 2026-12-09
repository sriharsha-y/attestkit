#!/usr/bin/env node
// One version for every attestkit package (lockstep).
//
//   node scripts/version.mjs check              all files agree
//   node scripts/version.mjs check v1.2.3       ...and equal this tag
//   node scripts/version.mjs check v1.2.3 --release
//                                              ...and CHANGELOG.md has a dated "## 1.2.3" section
//   node scripts/version.mjs set 1.2.3         write 1.2.3 everywhere
//   node scripts/version.mjs notes 1.2.3       print that CHANGELOG.md section (release notes)
//   node scripts/version.mjs changelog         copy CHANGELOG.md to packages/flutter (pub.dev
//                                              shows the package's own CHANGELOG.md)
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const V = '(\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?)';

// Text files: each regex has exactly one capture group, the version.
const textTargets = [
  ['packages/android/gradle.properties', new RegExp(`^VERSION_NAME=${V}$`, 'm')],
  ['AttestKit.podspec', new RegExp(`s\\.version\\s*=\\s*'${V}'`)],
  ['packages/flutter/pubspec.yaml', new RegExp(`^version: ${V}$`, 'm')],
  ['packages/flutter/ios/attestkit_flutter.podspec', new RegExp(`s\\.version\\s*=\\s*'${V}'`)],
  ['packages/flutter/android/build.gradle', new RegExp(`^version = "${V}"$`, 'm')],
  ['packages/flutter/android/build.gradle', new RegExp(`io\\.github\\.sriharsha-y:attestkit-android:${V}"`)],
  ['packages/react-native/android/build.gradle', new RegExp(`io\\.github\\.sriharsha-y:attestkit-android:${V}"`)],
  ['docs/android.md', new RegExp(`io\\.github\\.sriharsha-y:attestkit-android:${V}"`)],
  ['docs/flutter.md', new RegExp(`attestkit_flutter: \\^${V}`)],
  ['docs/ios.md', new RegExp(`:tag => 'v${V}'`)],
  ['README.md', new RegExp(`^> Status: \\*\\*${V}`, 'm')],
];

// JSON files: [file, path to the value].
const jsonTargets = [
  ['packages/verifier-node/package.json', ['version']],
  ['packages/react-native/package.json', ['version']],
  ['examples/server-node/package.json', ['version']],
  ['examples/server-node/package.json', ['dependencies', '@attestkit/verifier']],
  ['package-lock.json', ['packages', 'packages/verifier-node', 'version']],
  ['package-lock.json', ['packages', 'examples/server-node', 'version']],
  ['package-lock.json', ['packages', 'examples/server-node', 'dependencies', '@attestkit/verifier']],
];

const FLUTTER_CHANGELOG = 'packages/flutter/CHANGELOG.md';
const read = (f) => readFileSync(join(root, f), 'utf8');
const write = (f, s) => writeFileSync(join(root, f), s);

function getAt(obj, path) {
  return path.reduce((o, k) => (o == null ? undefined : o[k]), obj);
}
function setAt(obj, path, value) {
  const parent = getAt(obj, path.slice(0, -1));
  if (parent == null || !(path.at(-1) in parent)) throw new Error(`missing ${path.join('.')}`);
  parent[path.at(-1)] = value;
}

function collect() {
  const found = [];
  for (const [file, re] of textTargets) {
    const m = read(file).match(re);
    found.push({ where: `${file} ${re.source}`, value: m ? m[1] : undefined });
  }
  for (const [file, path] of jsonTargets) {
    found.push({ where: `${file} ${path.join('.')}`, value: getAt(JSON.parse(read(file)), path) });
  }
  return found;
}

function changelogSection(version) {
  const lines = read('CHANGELOG.md').split('\n');
  const start = lines.findIndex((l) => l.startsWith(`## ${version} `) || l === `## ${version}`);
  if (start < 0) return undefined;
  let end = lines.findIndex((l, i) => i > start && l.startsWith('## '));
  if (end < 0) end = lines.length;
  return { heading: lines[start], body: lines.slice(start + 1, end).join('\n').trim() };
}

function fail(msg) {
  console.error(`error: ${msg}`);
  process.exit(1);
}

const [cmd, arg, flag] = process.argv.slice(2);

if (cmd === 'check') {
  const found = collect();
  const missing = found.filter((f) => f.value === undefined);
  if (missing.length) fail(`version not found in:\n  ${missing.map((m) => m.where).join('\n  ')}`);
  const values = [...new Set(found.map((f) => f.value))];
  if (values.length !== 1) {
    fail(`versions differ:\n  ${found.map((f) => `${f.value}  ${f.where}`).join('\n  ')}`);
  }
  const version = values[0];
  if (arg !== undefined) {
    const expected = arg.replace(/^refs\/tags\//, '').replace(/^v/, '');
    if (expected !== version) fail(`tag ${arg} does not match the package version ${version}`);
  }
  if (flag === '--release') {
    const section = changelogSection(version);
    if (!section) fail(`CHANGELOG.md has no "## ${version}" section`);
    if (!/^## \S+ \(\d{4}-\d{2}-\d{2}\)$/.test(section.heading)) {
      fail(`CHANGELOG.md heading for ${version} needs a date, like "## ${version} (2026-12-31)"; found "${section.heading}"`);
    }
    if (!section.body) fail(`CHANGELOG.md section for ${version} is empty`);
  }
  if (read(FLUTTER_CHANGELOG) !== read('CHANGELOG.md')) {
    fail(`${FLUTTER_CHANGELOG} differs from CHANGELOG.md; run: node scripts/version.mjs changelog`);
  }
  console.log(`all ${found.length} version fields are ${version}`);
} else if (cmd === 'set') {
  if (!arg || !SEMVER.test(arg)) fail('usage: set <major.minor.patch>');
  for (const [file, re] of textTargets) {
    const s = read(file);
    if (!re.test(s)) fail(`version not found in ${file} (${re.source})`);
    write(file, s.replace(re, (m, old) => m.replace(old, arg)));
  }
  const byFile = new Map();
  for (const [file, path] of jsonTargets) {
    if (!byFile.has(file)) byFile.set(file, JSON.parse(read(file)));
    setAt(byFile.get(file), path, arg);
  }
  for (const [file, obj] of byFile) write(file, `${JSON.stringify(obj, null, 2)}\n`);
  console.log(`set ${textTargets.length + jsonTargets.length} version fields to ${arg}`);
  console.log(`next: add a "## ${arg} (YYYY-MM-DD)" section to CHANGELOG.md, then run: node scripts/version.mjs changelog`);
} else if (cmd === 'notes') {
  const version = (arg ?? '').replace(/^v/, '');
  const section = changelogSection(version);
  if (!section) fail(`CHANGELOG.md has no "## ${version}" section`);
  console.log(section.body);
} else if (cmd === 'changelog') {
  write(FLUTTER_CHANGELOG, read('CHANGELOG.md'));
  console.log(`copied CHANGELOG.md to ${FLUTTER_CHANGELOG}`);
} else {
  fail('usage: version.mjs check [tag] [--release] | set <version> | notes <version> | changelog');
}
