#!/usr/bin/env node
// Downloads the current Google Android attestation roots and Apple's App Attestation root
// into ./roots, and prints each SHA-256 fingerprint.
//
// Before trusting them, compare the fingerprints with the values published by Google
// (https://developer.android.com/privacy-and-security/security-key-attestation#root_certificate)
// and Apple (https://www.apple.com/certificateauthority/). Commit the files to your deployment,
// do not download them at request time.
import { X509Certificate, createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';

const out = new URL('../roots/', import.meta.url);
await mkdir(out, { recursive: true });

function fingerprint(pem) {
  const c = new X509Certificate(pem);
  return { subject: c.subject.replace(/\n/g, ', '), sha256: createHash('sha256').update(c.raw).digest('hex').toUpperCase().match(/../g).join(':') };
}

const g = await fetch('https://android.googleapis.com/attestation/root');
if (!g.ok) throw new Error(`Google roots: HTTP ${g.status}`);
const googleRoots = await g.json();
await writeFile(new URL('google-attestation-roots.json', out), JSON.stringify(googleRoots, null, 2) + '\n');
console.log('Google Android attestation roots:');
for (const pem of googleRoots) console.log('  ', fingerprint(pem));

const a = await fetch('https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem');
if (!a.ok) throw new Error(`Apple root: HTTP ${a.status}`);
const applePem = await a.text();
await writeFile(new URL('apple-app-attestation-root.pem', out), applePem);
console.log('Apple App Attestation Root CA:');
console.log('  ', fingerprint(applePem));
