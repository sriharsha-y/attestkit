import { describe, it, expect, beforeAll } from 'vitest';
import { verifyAppAttestAttestation, verifyAppAttestAssertion, buildClientData, AttestKitError } from '../src/index.js';
import { newPki, appAttestation, appAssertion, der, Pki, AAGUID_DEV, x509 } from './helpers.js';

const teamId = 'ABCDE12345';
const bundleId = 'com.example.app';
const appId = `${teamId}.${bundleId}`;
const challenge = Buffer.alloc(32, 5);
let pki: Pki;

beforeAll(async () => {
  pki = await newPki('Apple');
});

function code(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (e) {
    return (e as AttestKitError).code;
  }
  return undefined;
}

describe('verifyAppAttestAttestation', () => {
  it('rejects macOS keys (aclBlob extension present)', async () => {
    const acl = new x509.Extension('1.2.840.113635.100.8.6', false, new Uint8Array([0x30, 0x03, 0x04, 0x01, 0x00]));
    const a = await appAttestation(pki, { appId, challenge, extraCertExtensions: [acl] });
    expect(code(() => verifyAppAttestAttestation({ attestation: a.attestation, keyId: a.keyId.toString('base64'), challenge, teamId, bundleId, appleRoot: der(pki.root) }))).toBe('ENVIRONMENT_REJECTED');
  });

  it('accepts a valid production attestation', async () => {
    const a = await appAttestation(pki, { appId, challenge });
    const r = verifyAppAttestAttestation({ attestation: a.attestation, keyId: a.keyId.toString('base64'), challenge, teamId, bundleId, appleRoot: der(pki.root) });
    expect(r.environment).toBe('production');
    expect(r.receipt.toString()).toBe('receipt');
  });

  it('rejects a different challenge', async () => {
    const a = await appAttestation(pki, { appId, challenge });
    expect(code(() => verifyAppAttestAttestation({ attestation: a.attestation, keyId: a.keyId.toString('base64'), challenge: Buffer.alloc(32, 6), teamId, bundleId, appleRoot: der(pki.root) }))).toBe('NONCE_MISMATCH');
  });

  it('rejects another app ID', async () => {
    const a = await appAttestation(pki, { appId: 'OTHER.com.evil', challenge });
    expect(code(() => verifyAppAttestAttestation({ attestation: a.attestation, keyId: a.keyId.toString('base64'), challenge, teamId, bundleId, appleRoot: der(pki.root) }))).toBe('APP_ID_MISMATCH');
  });

  it('rejects a wrong keyId', async () => {
    const a = await appAttestation(pki, { appId, challenge });
    expect(code(() => verifyAppAttestAttestation({ attestation: a.attestation, keyId: Buffer.alloc(32).toString('base64'), challenge, teamId, bundleId, appleRoot: der(pki.root) }))).toBe('KEY_ID_MISMATCH');
  });

  it('rejects development unless allowed', async () => {
    const a = await appAttestation(pki, { appId, challenge, aaguid: AAGUID_DEV });
    const opts = { attestation: a.attestation, keyId: a.keyId.toString('base64'), challenge, teamId, bundleId, appleRoot: der(pki.root) };
    expect(code(() => verifyAppAttestAttestation(opts))).toBe('ENVIRONMENT_REJECTED');
    expect(verifyAppAttestAttestation({ ...opts, allowedEnvironments: ['production', 'development'] }).environment).toBe('development');
  });

  it('rejects an untrusted root', async () => {
    const other = await newPki('Other');
    const a = await appAttestation(pki, { appId, challenge });
    expect(code(() => verifyAppAttestAttestation({ attestation: a.attestation, keyId: a.keyId.toString('base64'), challenge, teamId, bundleId, appleRoot: der(other.root) }))).toBe('CHAIN_INVALID');
  });

  it('rejects a non-zero counter', async () => {
    const a = await appAttestation(pki, { appId, challenge, counter: 1 });
    expect(code(() => verifyAppAttestAttestation({ attestation: a.attestation, keyId: a.keyId.toString('base64'), challenge, teamId, bundleId, appleRoot: der(pki.root) }))).toBe('COUNTER_INVALID');
  });
});

describe('verifyAppAttestAssertion', () => {
  it('accepts a valid assertion and enforces counter and body', async () => {
    const a = await appAttestation(pki, { appId, challenge });
    const { publicKeyPem } = verifyAppAttestAttestation({ attestation: a.attestation, keyId: a.keyId.toString('base64'), challenge, teamId, bundleId, appleRoot: der(pki.root) });
    const clientData = buildClientData('{"payee":"X"}', Buffer.alloc(32, 1));
    const assertion = appAssertion(a.key, { appId, counter: 1, clientData });

    expect(verifyAppAttestAssertion({ assertion, clientData, publicKeyPem, previousCounter: 0, teamId, bundleId })).toMatchObject({ counter: 1, extensions: {} });
    expect(code(() => verifyAppAttestAssertion({ assertion, clientData, publicKeyPem, previousCounter: 1, teamId, bundleId }))).toBe('COUNTER_INVALID');
    const otherBody = buildClientData('{"payee":"Y"}', Buffer.alloc(32, 1));
    expect(code(() => verifyAppAttestAssertion({ assertion, clientData: otherBody, publicKeyPem, previousCounter: 0, teamId, bundleId }))).toBe('SIGNATURE_INVALID');
    expect(code(() => verifyAppAttestAssertion({ assertion, clientData, publicKeyPem, previousCounter: 0, teamId: 'OTHER12345', bundleId }))).toBe('APP_ID_MISMATCH');
  });
});

describe('App Attest extensions and malformed input', () => {
  const base = (a: { attestation: Buffer; keyId: Buffer }) => ({ attestation: a.attestation, keyId: a.keyId.toString('base64'), challenge, teamId, bundleId, appleRoot: der(pki.root) });

  it('reads the validation category and bundle version', async () => {
    const a = await appAttestation(pki, { appId, challenge, extensions: { apple_validation_category_01: 4, apple_bundle_version_01: '1.2.3' } });
    expect(verifyAppAttestAttestation(base(a)).extensions).toEqual({ validationCategory: 4, bundleVersion: '1.2.3' });
  });

  it('rejects invalid and disallowed categories', async () => {
    for (const c of [0, 3, 7, 9]) {
      const a = await appAttestation(pki, { appId, challenge, extensions: { apple_validation_category_01: c } });
      expect(code(() => verifyAppAttestAttestation(base(a)))).toBe('ENVIRONMENT_REJECTED');
    }
  });

  it('can require the category', async () => {
    const a = await appAttestation(pki, { appId, challenge });
    expect(code(() => verifyAppAttestAttestation({ ...base(a), validationCategories: { required: true } }))).toBe('ENVIRONMENT_REJECTED');
  });

  it('checks the category on assertions too', async () => {
    const a = await appAttestation(pki, { appId, challenge });
    const { publicKeyPem } = verifyAppAttestAttestation(base(a));
    const clientData = buildClientData('{}', Buffer.alloc(32, 1));
    const good = appAssertion(a.key, { appId, counter: 1, clientData, extensions: { validationCategory: 4 } });
    expect(verifyAppAttestAssertion({ assertion: good, clientData, publicKeyPem, previousCounter: 0, teamId, bundleId }).extensions.validationCategory).toBe(4);
    const bad = appAssertion(a.key, { appId, counter: 2, clientData, extensions: { validationCategory: 8 } });
    expect(code(() => verifyAppAttestAssertion({ assertion: bad, clientData, publicKeyPem, previousCounter: 1, teamId, bundleId }))).toBe('ENVIRONMENT_REJECTED');
    const dev = appAssertion(a.key, { appId, counter: 3, clientData, extensions: { validationCategory: 3 } });
    expect(code(() => verifyAppAttestAssertion({ assertion: dev, clientData, publicKeyPem, previousCounter: 2, teamId, bundleId }))).toBe('ENVIRONMENT_REJECTED');
    expect(verifyAppAttestAssertion({ assertion: dev, clientData, publicKeyPem, previousCounter: 2, teamId, bundleId, environment: 'development' }).counter).toBe(3);
  });

  it('rejects a tampered assertion signature', async () => {
    const a = await appAttestation(pki, { appId, challenge });
    const { publicKeyPem } = verifyAppAttestAttestation(base(a));
    const clientData = buildClientData('{}', Buffer.alloc(32, 1));
    const other = await appAttestation(pki, { appId, challenge });
    const forged = appAssertion(other.key, { appId, counter: 1, clientData });
    expect(code(() => verifyAppAttestAssertion({ assertion: forged, clientData, publicKeyPem, previousCounter: 0, teamId, bundleId }))).toBe('SIGNATURE_INVALID');
  });

  it('rejects non-byte CBOR fields cleanly', async () => {
    const { encode } = await import('cbor-x');
    const bad = Buffer.from(encode({ fmt: 'apple-appattest', attStmt: { x5c: [12345, 1], receipt: Buffer.alloc(1) }, authData: Buffer.alloc(40) }));
    expect(code(() => verifyAppAttestAttestation({ attestation: bad, keyId: 'AA', challenge, teamId, bundleId, appleRoot: der(pki.root) }))).toBe('INVALID_INPUT');
  });
});
