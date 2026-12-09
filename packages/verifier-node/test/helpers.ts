import 'reflect-metadata';
import { webcrypto, createPrivateKey, sign, KeyObject } from 'node:crypto';
import * as x509 from '@peculiar/x509';
export { x509 };
import { AsnConvert, OctetString } from '@peculiar/asn1-schema';
import {
  AttestationApplicationId,
  AttestationPackageInfo,
  AuthorizationList,
  KeyDescription,
  RootOfTrust,
  SecurityLevel,
  VerifiedBootState,
  id_ce_keyDescription,
} from '@peculiar/asn1-android';
import { encode } from 'cbor-x';
import { sha256 } from '../src/encoding.js';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);

const ALG = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const SIGN = { name: 'ECDSA', hash: 'SHA-256' } as const;

export interface TestKey {
  keys: CryptoKeyPair;
  privateKey: KeyObject;
}

export async function newKey(): Promise<TestKey> {
  const keys = (await webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey));
  return { keys, privateKey: createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' }) };
}

const DAY = 86_400_000;
let serial = 1;

async function cert(opts: {
  subject: string;
  issuer: string;
  key: TestKey;
  issuerKey: TestKey;
  ca: boolean;
  extensions?: x509.Extension[];
  notBefore?: Date;
  notAfter?: Date;
}): Promise<x509.X509Certificate> {
  return x509.X509CertificateGenerator.create({
    serialNumber: (serial++).toString(16).padStart(2, '0'),
    subject: opts.subject,
    issuer: opts.issuer,
    notBefore: opts.notBefore ?? new Date(Date.now() - DAY),
    notAfter: opts.notAfter ?? new Date(Date.now() + 365 * DAY),
    signingAlgorithm: SIGN,
    publicKey: opts.key.keys.publicKey,
    signingKey: opts.issuerKey.keys.privateKey,
    extensions: [new x509.BasicConstraintsExtension(opts.ca, undefined, true), ...(opts.extensions ?? [])],
  });
}

export interface Pki {
  rootKey: TestKey;
  root: x509.X509Certificate;
  interKey: TestKey;
  inter: x509.X509Certificate;
}

export async function newPki(name = 'Test', rootExtra = ''): Promise<Pki> {
  const rootKey = await newKey();
  const rootName = `CN=${name} Root${rootExtra}`;
  const root = await cert({ subject: rootName, issuer: rootName, key: rootKey, issuerKey: rootKey, ca: true });
  const interKey = await newKey();
  const inter = await cert({ subject: `CN=${name} Inter`, issuer: rootName, key: interKey, issuerKey: rootKey, ca: true });
  return { rootKey, root, interKey, inter };
}

export const der = (c: x509.X509Certificate) => Buffer.from(c.rawData);

// ---------- Android ----------

export interface AndroidLeafOptions {
  challenge: Buffer;
  packageName?: string;
  signingDigest?: Buffer;
  securityLevel?: SecurityLevel;
  bootState?: VerifiedBootState;
  deviceLocked?: boolean;
  osPatchLevel?: number;
  userAuthType?: number;
  authTimeout?: number;
  notAfter?: Date;
  notBefore?: Date;
}

export async function androidLeaf(pki: Pki, o: AndroidLeafOptions): Promise<{ leaf: x509.X509Certificate; key: TestKey }> {
  const appId = new AttestationApplicationId({
    packageInfos: [new AttestationPackageInfo({ packageName: new OctetString(Buffer.from(o.packageName ?? 'com.example.app')), version: 1 })],
    signatureDigests: [new OctetString(o.signingDigest ?? Buffer.alloc(32, 0xab))],
  });
  const level = o.securityLevel ?? SecurityLevel.trustedEnvironment;
  const hw = new AuthorizationList({
    purpose: undefined,
    rootOfTrust: new RootOfTrust({
      verifiedBootKey: new OctetString(Buffer.alloc(32, 1)),
      deviceLocked: o.deviceLocked ?? true,
      verifiedBootState: o.bootState ?? VerifiedBootState.verified,
      verifiedBootHash: new OctetString(Buffer.alloc(32, 2)),
    }),
    osPatchLevel: o.osPatchLevel ?? 202601,
  });
  if (o.userAuthType !== undefined) {
    hw.userAuthType = o.userAuthType;
    hw.authTimeout = o.authTimeout;
  } else {
    hw.noAuthRequired = null;
  }
  const kd = new KeyDescription({
    attestationVersion: 300,
    attestationSecurityLevel: level,
    keymasterVersion: 300,
    keymasterSecurityLevel: level,
    attestationChallenge: new OctetString(o.challenge),
    uniqueId: new OctetString(Buffer.alloc(0)),
    softwareEnforced: new AuthorizationList({
      attestationApplicationId: new OctetString(AsnConvert.serialize(appId)),
    }),
    teeEnforced: hw,
  });
  const key = await newKey();
  const leaf = await cert({
    subject: 'CN=Android Keystore Key',
    issuer: 'CN=Test Inter',
    key,
    issuerKey: pki.interKey,
    ca: false,
    notAfter: o.notAfter,
    notBefore: o.notBefore,
    extensions: [new x509.Extension(id_ce_keyDescription, false, AsnConvert.serialize(kd))],
  });
  return { leaf, key };
}

// ---------- Apple ----------

export function nonceExtension(nonce: Buffer): Buffer {
  const octet = Buffer.concat([Buffer.from([0x04, nonce.length]), nonce]);
  const tagged = Buffer.concat([Buffer.from([0xa1, octet.length]), octet]);
  return Buffer.concat([Buffer.from([0x30, tagged.length]), tagged]);
}

export async function uncompressedPoint(key: TestKey): Promise<Buffer> {
  return Buffer.from(await webcrypto.subtle.exportKey('raw', key.keys.publicKey));
}

export function authData(opts: { appId: string; counter: number; aaguid?: Buffer; credentialId?: Buffer; extensions?: Record<string, unknown> }): Buffer {
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(opts.counter);
  const parts = [sha256(Buffer.from(opts.appId)), Buffer.from([0x40]), counter];
  if (opts.aaguid && opts.credentialId) {
    const len = Buffer.alloc(2);
    len.writeUInt16BE(opts.credentialId.length);
    parts.push(opts.aaguid, len, opts.credentialId, Buffer.from([0xa0]));
  }
  if (opts.extensions) parts.push(Buffer.from(encode(opts.extensions)));
  return Buffer.concat(parts);
}

export const AAGUID_PROD = Buffer.concat([Buffer.from('appattest'), Buffer.alloc(7)]);
export const AAGUID_DEV = Buffer.from('appattestdevelop');

export async function appAttestation(pki: Pki, o: { appId: string; challenge: Buffer; aaguid?: Buffer; counter?: number; keyIdOverride?: Buffer; extensions?: Record<string, unknown>; extraCertExtensions?: x509.Extension[] }) {
  const key = await newKey();
  const point = await uncompressedPoint(key);
  const keyId = sha256(point);
  const ad = authData({ appId: o.appId, counter: o.counter ?? 0, aaguid: o.aaguid ?? AAGUID_PROD, credentialId: o.keyIdOverride ?? keyId, extensions: o.extensions });
  const nonce = sha256(ad, sha256(o.challenge));
  const leaf = await cert({
    subject: 'CN=App Attest Key',
    issuer: 'CN=Test Inter',
    key,
    issuerKey: pki.interKey,
    ca: false,
    extensions: [new x509.Extension('1.2.840.113635.100.8.2', false, new Uint8Array(nonceExtension(nonce))), ...(o.extraCertExtensions ?? [])],
  });
  const attestation = Buffer.from(
    encode({ fmt: 'apple-appattest', attStmt: { x5c: [der(leaf), der(pki.inter)], receipt: Buffer.from('receipt') }, authData: ad }),
  );
  return { key, keyId, attestation };
}

export function appAssertion(key: TestKey, o: { appId: string; counter: number; clientData: Buffer; extensions?: Record<string, unknown> }): Buffer {
  const ad = authData({ appId: o.appId, counter: o.counter, extensions: o.extensions });
  const signature = sign('sha256', sha256(ad, sha256(o.clientData)), key.privateKey);
  return Buffer.from(encode({ signature, authenticatorData: ad }));
}
