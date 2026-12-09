import { describe, it, expect, beforeAll } from 'vitest';
import { generateKeyPairSync, sign } from 'node:crypto';
import { SecurityLevel, VerifiedBootState } from '@peculiar/asn1-android';
import { verifyAndroidKeyAttestation, verifyDeviceSignature, revocationListFromJson, buildClientData, AttestKitError } from '../src/index.js';
import { newPki, androidLeaf, der, Pki } from './helpers.js';

const challenge = Buffer.alloc(32, 7);
const digest = Buffer.alloc(32, 0xab);
let pki: Pki;

beforeAll(async () => {
  pki = await newPki();
});

function base(chain: Buffer[], extra: Partial<Parameters<typeof verifyAndroidKeyAttestation>[0]> = {}) {
  return {
    certificateChain: chain,
    challenge,
    trustedRoots: [der(pki.root)],
    packageName: 'com.example.app',
    signingCertDigests: [digest.toString('hex').toUpperCase().match(/../g)!.join(':')],
    revocationList: false as const,
    ...extra,
  };
}

async function chainFor(o: Parameters<typeof androidLeaf>[1]) {
  const { leaf, key } = await androidLeaf(pki, o);
  return { chain: [der(leaf), der(pki.inter), der(pki.root)], key };
}

function code(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (e) {
    return (e as AttestKitError).code;
  }
  return undefined;
}

describe('verifyAndroidKeyAttestation', () => {
  it('accepts a valid chain and returns the key and details', async () => {
    const { chain } = await chainFor({ challenge, signingDigest: digest });
    const r = verifyAndroidKeyAttestation(base(chain));
    expect(r.securityLevel).toBe('TrustedEnvironment');
    expect(r.bootState).toBe('Verified');
    expect(r.deviceLocked).toBe(true);
    expect(r.appIdTrusted).toBe(true);
    expect(r.packageNames).toEqual(['com.example.app']);
    expect(r.userAuth.required).toBe(false);
    expect(r.publicKeyPem).toContain('BEGIN PUBLIC KEY');
  });

  it('rejects a different challenge', async () => {
    const { chain } = await chainFor({ challenge: Buffer.alloc(32, 8), signingDigest: digest });
    expect(code(() => verifyAndroidKeyAttestation(base(chain)))).toBe('CHALLENGE_MISMATCH');
  });

  it('rejects an untrusted root', async () => {
    const other = await newPki('Other');
    const { chain } = await chainFor({ challenge, signingDigest: digest });
    expect(code(() => verifyAndroidKeyAttestation(base(chain, { trustedRoots: [der(other.root)] })))).toBe('ROOT_UNTRUSTED');
  });

  it('rejects a broken chain', async () => {
    const other = await newPki('Other');
    const { chain } = await chainFor({ challenge, signingDigest: digest });
    expect(code(() => verifyAndroidKeyAttestation(base([chain[0]!, der(other.inter), der(pki.root)])))).toBe('CHAIN_INVALID');
  });

  it('rejects software-level keys by default', async () => {
    const { chain } = await chainFor({ challenge, signingDigest: digest, securityLevel: SecurityLevel.software });
    expect(code(() => verifyAndroidKeyAttestation(base(chain)))).toBe('SECURITY_LEVEL_REJECTED');
  });

  it('accepts StrongBox', async () => {
    const { chain } = await chainFor({ challenge, signingDigest: digest, securityLevel: SecurityLevel.strongBox });
    expect(verifyAndroidKeyAttestation(base(chain)).securityLevel).toBe('StrongBox');
  });

  it('rejects unverified boot and unlocked bootloader', async () => {
    const a = await chainFor({ challenge, signingDigest: digest, bootState: VerifiedBootState.unverified });
    expect(code(() => verifyAndroidKeyAttestation(base(a.chain)))).toBe('BOOT_STATE_REJECTED');
    const b = await chainFor({ challenge, signingDigest: digest, deviceLocked: false });
    expect(code(() => verifyAndroidKeyAttestation(base(b.chain)))).toBe('BOOTLOADER_UNLOCKED');
    // Relaxed for testing: accepted, but the app checks are flagged as advisory.
    expect(verifyAndroidKeyAttestation({ ...base(b.chain), requireLockedBootloader: false }).appIdTrusted).toBe(false);
  });

  it('rejects the wrong package and signing certificate', async () => {
    const a = await chainFor({ challenge, signingDigest: digest, packageName: 'com.evil.app' });
    expect(code(() => verifyAndroidKeyAttestation(base(a.chain)))).toBe('APP_ID_MISMATCH');
    const b = await chainFor({ challenge, signingDigest: Buffer.alloc(32, 0xcd) });
    expect(code(() => verifyAndroidKeyAttestation(base(b.chain)))).toBe('SIGNING_CERT_MISMATCH');
  });

  it('enforces a minimum patch level when set', async () => {
    const { chain } = await chainFor({ challenge, signingDigest: digest, osPatchLevel: 202301 });
    expect(code(() => verifyAndroidKeyAttestation(base(chain, { minOsPatchLevel: 202501 })))).toBe('PATCH_LEVEL_TOO_OLD');
  });

  it('rejects revoked certificates', async () => {
    const { chain } = await chainFor({ challenge, signingDigest: digest });
    const { X509Certificate } = await import('node:crypto');
    const serial = new X509Certificate(chain[1]!).serialNumber.toLowerCase().replace(/^0+/, '');
    const list = revocationListFromJson({ entries: { [serial]: { status: 'REVOKED', reason: 'KEY_COMPROMISE' } } });
    expect(code(() => verifyAndroidKeyAttestation(base(chain, { revocationList: list })))).toBe('CERT_REVOKED');
  });

  it('requires an explicit revocation decision', async () => {
    const { chain } = await chainFor({ challenge, signingDigest: digest });
    expect(code(() => verifyAndroidKeyAttestation({ ...base(chain), revocationList: undefined as never }))).toBe('INVALID_INPUT');
  });

  it('rejects certificates appended below the attestation certificate', async () => {
    const { chain } = await chainFor({ challenge, signingDigest: digest });
    expect(code(() => verifyAndroidKeyAttestation(base([chain[1]!, chain[2]!])))).toBe('EXTENSION_MISSING');
  });

  it('reports user-auth rules', async () => {
    const { chain } = await chainFor({ challenge, signingDigest: digest, userAuthType: 2, authTimeout: 0 });
    const r = verifyAndroidKeyAttestation(base(chain));
    expect(r.userAuth).toEqual({ required: true, type: 2, timeoutSeconds: 0 });
  });

  it('refuses device keys that are not EC P-256', () => {
    const data = Buffer.from('body');
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const k1 = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
    for (const { publicKey, privateKey } of [rsa, k1]) {
      const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
      const signature = sign('sha256', data, privateKey).toString('base64');
      expect(code(() => verifyDeviceSignature({ publicKeyPem, data, signature }))).toBe('INVALID_INPUT');
    }
  });

  it('verifies signatures made with the attested key', async () => {
    const { chain, key } = await chainFor({ challenge, signingDigest: digest });
    const r = verifyAndroidKeyAttestation(base(chain));
    const data = buildClientData('{"amount":100}', Buffer.alloc(32, 9));
    const signature = sign('sha256', data, key.privateKey);
    expect(() => verifyDeviceSignature({ publicKeyPem: r.publicKeyPem, data, signature })).not.toThrow();
    const tampered = buildClientData('{"amount":999}', Buffer.alloc(32, 9));
    expect(code(() => verifyDeviceSignature({ publicKeyPem: r.publicKeyPem, data: tampered, signature }))).toBe('SIGNATURE_INVALID');
  });
});

describe('validity periods', () => {
  const past = { notBefore: new Date(Date.now() - 900 * 86_400_000), notAfter: new Date(Date.now() - 400 * 86_400_000) };

  it('rejects an expired leaf under a non-legacy root', async () => {
    const { chain } = await chainFor({ challenge, signingDigest: digest, ...past });
    expect(code(() => verifyAndroidKeyAttestation(base(chain)))).toBe('CERT_EXPIRED');
  });

  it('accepts an expired factory-provisioned chain under the legacy root (Google guidance)', async () => {
    const legacy = await newPki('Legacy', ', 2.5.4.5=f92009e853b6b045');
    const { leaf } = await androidLeaf(legacy, { challenge, signingDigest: digest, ...past });
    const chain = [der(leaf), der(legacy.inter), der(legacy.root)];
    const r = verifyAndroidKeyAttestation({ ...base(chain), trustedRoots: [der(legacy.root)] });
    expect(r.bootState).toBe('Verified');
  });
});

describe('user auth', () => {
  it('treats userAuthType 0 as no user authentication', async () => {
    const { chain } = await chainFor({ challenge, signingDigest: digest, userAuthType: 0 });
    expect(verifyAndroidKeyAttestation(base(chain)).userAuth.required).toBe(false);
  });
});
