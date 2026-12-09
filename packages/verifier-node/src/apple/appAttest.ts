import { X509Certificate, createPublicKey, verify } from 'node:crypto';
import { decode, decodeMultiple } from 'cbor-x';
import { AttestKitError } from '../errors.js';
import { BytesInput, bytesEqual, sha256, toBuffer } from '../encoding.js';
import { getExtension, parseCert, parseRoots, verifyChain } from '../x509util.js';

/** credCert extension that carries the nonce. */
const OID_APPLE_NONCE = '1.2.840.113635.100.8.2';
/** macOS only: the key's access-policy hash (aclBlob). */
const OID_APPLE_MACOS_ACL = '1.2.840.113635.100.8.6';
const AAGUID_PRODUCTION = Buffer.concat([Buffer.from('appattest', 'ascii'), Buffer.alloc(7)]);
const AAGUID_DEVELOPMENT = Buffer.from('appattestdevelop', 'ascii');

export type AppAttestEnvironment = 'production' | 'development';

export interface AppAttestAttestationOptions {
  /** CBOR attestation object from attestKey(). */
  attestation: BytesInput;
  /** keyId from generateKey() (base64). */
  keyId: string;
  /** The raw challenge bytes your server issued. The app passes SHA-256(challenge) as clientDataHash. */
  challenge: BytesInput;
  teamId: string;
  bundleId: string;
  /** Apple App Attestation Root CA (PEM or DER). */
  appleRoot: string | Uint8Array;
  /** Environments to accept. Default ['production']. Add 'development' only in lower environments. */
  allowedEnvironments?: AppAttestEnvironment[];
  /** See {@link ValidationCategoryPolicy}. */
  validationCategories?: ValidationCategoryPolicy;
  now?: Date;
}

/**
 * Apple's launch validation category, reported in the authenticator data `extensions` on
 * recent OS versions (iOS 27+). 2 = TestFlight, 3 = development signing, 4 = App Store,
 * 5 = Enterprise / ad-hoc, 6 = Developer ID, 10 = other. 0 is invalid and 7-9 are never acceptable.
 */
export interface ValidationCategoryPolicy {
  /** Categories to accept when present. Default [2, 4] (TestFlight, App Store); [2, 3, 4] when development is allowed. */
  allowed?: number[];
  /** Reject when the category is missing (older OS versions don't send it). Default false. */
  required?: boolean;
}

export interface AppAttestExtensions {
  validationCategory?: number;
  bundleVersion?: string;
}

export interface AppAttestAttestationResult {
  /** Public key (SPKI, PEM). Store it with the keyId and counter 0. */
  publicKeyPem: string;
  keyId: string;
  environment: AppAttestEnvironment;
  /**
   * Receipt for Apple's fraud metric endpoint. Apple asks servers to verify and store it
   * immediately; this library does not verify the receipt's PKCS#7 signature yet.
   */
  receipt: Buffer;
  /** Present on recent OS versions only. */
  extensions: AppAttestExtensions;
}

interface AttestationObject {
  fmt: string;
  attStmt: { x5c: Uint8Array[]; receipt: Uint8Array };
  authData: Uint8Array;
}

interface AuthData {
  rpIdHash: Buffer;
  flags: number;
  counter: number;
  aaguid?: Buffer;
  credentialId?: Buffer;
  extensions: AppAttestExtensions;
}

const NEVER_ACCEPTABLE = new Set([0, 7, 8, 9]);

/** Reads the optional `extensions` CBOR map. Apple's guide names the keys differently in the attestation and assertion sections, so both are read. */
function readExtensions(value: unknown): AppAttestExtensions {
  if (value === undefined) return {};
  const get = (k: string): unknown => (value instanceof Map ? value.get(k) : (value as Record<string, unknown>)?.[k]);
  if (!value || typeof value !== 'object') throw new AttestKitError('INVALID_INPUT', 'authenticator data extensions are malformed');
  const category = get('apple_validation_category_01') ?? get('validationCategory');
  const version = get('apple_bundle_version_01') ?? get('bundleVersion');
  if (category !== undefined && (typeof category !== 'number' || !Number.isInteger(category))) {
    throw new AttestKitError('INVALID_INPUT', 'validation category is malformed');
  }
  if (version !== undefined && typeof version !== 'string') throw new AttestKitError('INVALID_INPUT', 'bundle version is malformed');
  return { validationCategory: category as number | undefined, bundleVersion: version as string | undefined };
}

function checkCategory(ext: AppAttestExtensions, policy: ValidationCategoryPolicy | undefined, devAllowed: boolean): void {
  const c = ext.validationCategory;
  if (c === undefined) {
    if (policy?.required) throw new AttestKitError('ENVIRONMENT_REJECTED', 'Launch validation category is missing');
    return;
  }
  const allowed = policy?.allowed ?? (devAllowed ? [2, 3, 4] : [2, 4]);
  if (NEVER_ACCEPTABLE.has(c) || !allowed.includes(c)) {
    throw new AttestKitError('ENVIRONMENT_REJECTED', `Launch validation category ${c} is not allowed`);
  }
}

function bytes(v: unknown, field: string): Buffer {
  if (!(v instanceof Uint8Array)) throw new AttestKitError('INVALID_INPUT', `${field} must be a byte string`);
  return Buffer.from(v);
}

function parseAuthData(raw: Buffer, withCredential: boolean): AuthData {
  if (raw.length < 37) throw new AttestKitError('INVALID_INPUT', 'authenticatorData is too short');
  const out: AuthData = { rpIdHash: raw.subarray(0, 32), flags: raw[32]!, counter: raw.readUInt32BE(33), extensions: {} };
  let rest = raw.subarray(37);
  if (withCredential) {
    if (raw.length < 55) throw new AttestKitError('INVALID_INPUT', 'authenticatorData has no attested credential');
    out.aaguid = raw.subarray(37, 53);
    const len = raw.readUInt16BE(53);
    if (raw.length < 55 + len) throw new AttestKitError('INVALID_INPUT', 'credentialId is truncated');
    out.credentialId = raw.subarray(55, 55 + len);
    rest = raw.subarray(55 + len);
  }
  if (rest.length) {
    // Attestation: COSE public key, then the optional extensions map. Assertion: optional extensions map.
    let items: unknown[];
    try {
      items = decodeMultiple(rest) as unknown[];
    } catch {
      throw new AttestKitError('INVALID_INPUT', 'authenticatorData trailing data is not valid CBOR');
    }
    const extIndex = withCredential ? 1 : 0;
    if (items.length > extIndex + 1) throw new AttestKitError('INVALID_INPUT', 'authenticatorData has unexpected trailing data');
    out.extensions = readExtensions(items[extIndex]);
  }
  return out;
}

/** Reads SEQUENCE { [1] EXPLICIT OCTET STRING } from the nonce extension. */
function readNonceExtension(der: Buffer): Buffer {
  let p = 0;
  const readLen = (): number => {
    let len = der[p++]!;
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n < 1 || n > 2) throw new Error('bad length');
      len = 0;
      for (let i = 0; i < n; i++) len = (len << 8) | der[p++]!;
    }
    if (p + len > der.length) throw new Error('truncated');
    return len;
  };
  try {
    if (der[p++] !== 0x30) throw new Error('not a sequence');
    readLen();
    if (der[p++] !== 0xa1) throw new Error('no [1] tag');
    readLen();
    if (der[p++] !== 0x04) throw new Error('not an octet string');
    const n = readLen();
    return der.subarray(p, p + n);
  } catch {
    throw new AttestKitError('EXTENSION_MISSING', 'App Attest nonce extension is malformed');
  }
}

function uncompressedPoint(cert: X509Certificate): Buffer {
  const jwk = cert.publicKey.export({ format: 'jwk' }) as { crv?: string; x?: string; y?: string };
  if (jwk.crv !== 'P-256' || !jwk.x || !jwk.y) throw new AttestKitError('INVALID_INPUT', 'credCert key is not P-256');
  return Buffer.concat([Buffer.from([0x04]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
}

function appIdHash(teamId: string, bundleId: string): Buffer {
  if (!teamId || !bundleId) throw new AttestKitError('INVALID_INPUT', 'teamId and bundleId are required');
  return sha256(Buffer.from(`${teamId}.${bundleId}`, 'utf8'));
}

/**
 * Verifies an App Attest attestation object, following Apple's
 * "Validating apps that connect to your server" steps. Run on your server only.
 */
export function verifyAppAttestAttestation(opts: AppAttestAttestationOptions): AppAttestAttestationResult {
  const now = opts.now ?? new Date();
  let obj: AttestationObject;
  try {
    obj = decode(toBuffer(opts.attestation, 'attestation')) as AttestationObject;
  } catch {
    throw new AttestKitError('INVALID_INPUT', 'attestation is not valid CBOR');
  }
  if (obj?.fmt !== 'apple-appattest' || !Array.isArray(obj.attStmt?.x5c) || !obj.authData) {
    throw new AttestKitError('INVALID_INPUT', 'attestation has an unexpected format');
  }

  // 1. Certificate chain: credCert -> intermediate(s) -> Apple App Attestation Root CA.
  const chainDer = obj.attStmt.x5c.map((c, i) => bytes(c, `x5c[${i}]`));
  if (chainDer.length < 2) throw new AttestKitError('CHAIN_INVALID', 'x5c must contain the credential and intermediate certificates');
  const chain = chainDer.map((d, i) => parseCert(d, `x5c[${i}]`));
  const root = parseRoots([opts.appleRoot]);
  verifyChain([...chain, root[0]!], root, { now, checkValidity: true });

  // 2-4. nonce = SHA256(authData || clientDataHash) must equal the credCert extension.
  const authDataRaw = bytes(obj.authData, 'authData');
  const receipt = bytes(obj.attStmt.receipt, 'receipt');
  const clientDataHash = sha256(toBuffer(opts.challenge, 'challenge'));
  const nonce = sha256(authDataRaw, clientDataHash);
  const ext = getExtension(chainDer[0]!, OID_APPLE_NONCE);
  if (!ext) throw new AttestKitError('EXTENSION_MISSING', 'credCert has no nonce extension');
  if (!bytesEqual(readNonceExtension(Buffer.from(ext)), nonce)) {
    throw new AttestKitError('NONCE_MISMATCH', 'Nonce does not match the challenge');
  }
  // macOS keys need extra checks (the aclBlob policy and a signing-identifier RP ID) that this
  // library doesn't implement, so they are rejected rather than half-verified.
  if (getExtension(chainDer[0]!, OID_APPLE_MACOS_ACL)) {
    throw new AttestKitError('ENVIRONMENT_REJECTED', 'macOS App Attest keys are not supported');
  }

  // 5. keyId must be SHA256 of the credCert public key (uncompressed point).
  const keyIdBytes = toBuffer(opts.keyId, 'keyId');
  if (!bytesEqual(sha256(uncompressedPoint(chain[0]!)), keyIdBytes)) {
    throw new AttestKitError('KEY_ID_MISMATCH', 'keyId does not match the attested public key');
  }

  // 6-9. authData checks.
  const ad = parseAuthData(authDataRaw, true);
  if (!bytesEqual(ad.rpIdHash, appIdHash(opts.teamId, opts.bundleId))) {
    throw new AttestKitError('APP_ID_MISMATCH', 'App ID hash does not match teamId.bundleId');
  }
  if (ad.counter !== 0) throw new AttestKitError('COUNTER_INVALID', 'Attestation counter must be 0');
  let environment: AppAttestEnvironment;
  if (bytesEqual(ad.aaguid!, AAGUID_PRODUCTION)) environment = 'production';
  else if (bytesEqual(ad.aaguid!, AAGUID_DEVELOPMENT)) environment = 'development';
  else throw new AttestKitError('ENVIRONMENT_REJECTED', 'Unknown App Attest environment');
  if (!(opts.allowedEnvironments ?? ['production']).includes(environment)) {
    throw new AttestKitError('ENVIRONMENT_REJECTED', `Environment ${environment} is not allowed`);
  }
  if (!bytesEqual(ad.credentialId!, keyIdBytes)) {
    throw new AttestKitError('KEY_ID_MISMATCH', 'credentialId does not match keyId');
  }
  checkCategory(ad.extensions, opts.validationCategories, environment === 'development');

  return {
    publicKeyPem: chain[0]!.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    keyId: keyIdBytes.toString('base64'),
    environment,
    receipt,
    extensions: ad.extensions,
  };
}

export interface AppAttestAssertionOptions {
  /** CBOR assertion from generateAssertion(). */
  assertion: BytesInput;
  /** The exact bytes the app hashed into clientDataHash, normally buildClientData(body, challenge). */
  clientData: Uint8Array;
  /** Public key stored at attestation. */
  publicKeyPem: string;
  /** Counter stored from the previous successful check (0 after attestation). */
  previousCounter: number;
  teamId: string;
  bundleId: string;
  /** See {@link ValidationCategoryPolicy}. Use the same policy as at attestation. */
  validationCategories?: ValidationCategoryPolicy;
  /** The environment returned when this key was attested. Default 'production'. */
  environment?: AppAttestEnvironment;
}

/** Verifies an App Attest assertion. Returns the new counter, which you must store. */
export function verifyAppAttestAssertion(opts: AppAttestAssertionOptions): { counter: number; extensions: AppAttestExtensions } {
  let obj: { signature?: Uint8Array; authenticatorData?: Uint8Array };
  try {
    obj = decode(toBuffer(opts.assertion, 'assertion'));
  } catch {
    throw new AttestKitError('INVALID_INPUT', 'assertion is not valid CBOR');
  }
  if (!obj?.signature || !obj.authenticatorData) throw new AttestKitError('INVALID_INPUT', 'assertion has an unexpected format');

  const authData = bytes(obj.authenticatorData, 'authenticatorData');
  const signature = bytes(obj.signature, 'signature');
  const nonce = sha256(authData, sha256(opts.clientData));
  let ok = false;
  try {
    ok = verify('sha256', nonce, createPublicKey(opts.publicKeyPem), signature);
  } catch {
    ok = false;
  }
  if (!ok) throw new AttestKitError('SIGNATURE_INVALID', 'Assertion signature is invalid');

  const ad = parseAuthData(authData, false);
  if (!bytesEqual(ad.rpIdHash, appIdHash(opts.teamId, opts.bundleId))) {
    throw new AttestKitError('APP_ID_MISMATCH', 'App ID hash does not match teamId.bundleId');
  }
  if (ad.counter <= opts.previousCounter) throw new AttestKitError('COUNTER_INVALID', 'Counter did not increase (possible replay)');
  checkCategory(ad.extensions, opts.validationCategories, opts.environment === 'development');
  return { counter: ad.counter, extensions: ad.extensions };
}
