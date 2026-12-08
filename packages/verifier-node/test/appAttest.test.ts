import { describe, it, expect, beforeAll } from 'vitest';
import { verifyAppAttestAttestation, verifyAppAttestAssertion, buildClientData, AttestKitError } from '../src/index.js';
import { newPki, appAttestation, appAssertion, der, Pki, AAGUID_DEV } from './helpers.js';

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

    expect(verifyAppAttestAssertion({ assertion, clientData, publicKeyPem, previousCounter: 0, teamId, bundleId })).toEqual({ counter: 1 });
    expect(code(() => verifyAppAttestAssertion({ assertion, clientData, publicKeyPem, previousCounter: 1, teamId, bundleId }))).toBe('COUNTER_INVALID');
    const otherBody = buildClientData('{"payee":"Y"}', Buffer.alloc(32, 1));
    expect(code(() => verifyAppAttestAssertion({ assertion, clientData: otherBody, publicKeyPem, previousCounter: 0, teamId, bundleId }))).toBe('SIGNATURE_INVALID');
    expect(code(() => verifyAppAttestAssertion({ assertion, clientData, publicKeyPem, previousCounter: 0, teamId: 'OTHER12345', bundleId }))).toBe('APP_ID_MISMATCH');
  });
});
