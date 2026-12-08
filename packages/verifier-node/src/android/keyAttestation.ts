import { X509Certificate as NodeX509 } from 'node:crypto';
import { AsnConvert } from '@peculiar/asn1-schema';
import {
  AttestationApplicationId,
  AuthorizationList,
  NonStandardAuthorizationList,
  NonStandardKeyDescription,
  RootOfTrust,
  SecurityLevel,
  VerifiedBootState,
  id_ce_keyDescription,
} from '@peculiar/asn1-android';
import { AttestKitError } from '../errors.js';
import { BytesInput, bytesEqual, hex, toBuffer } from '../encoding.js';
import { getExtension, normalisedSerial, parseCert, parseRoots, verifyChain } from '../x509util.js';
import type { RevocationList } from './revocation.js';

export type AndroidSecurityLevel = 'Software' | 'TrustedEnvironment' | 'StrongBox';
export type AndroidBootState = 'Verified' | 'SelfSigned' | 'Unverified' | 'Failed';

/** Provisioning information extension (present on Remote Key Provisioning chains). */
const ID_PROVISIONING_INFO = '1.3.6.1.4.1.11129.2.1.30';

export interface AndroidKeyAttestationOptions {
  /** Certificate chain from KeyStore.getCertificateChain(), leaf first. DER bytes or base64 strings. */
  certificateChain: BytesInput[];
  /** The raw challenge bytes your server issued and the app passed to setAttestationChallenge(). */
  challenge: BytesInput;
  /** Google attestation root certificates (PEM or DER). Trust every currently published root. */
  trustedRoots: (string | Uint8Array)[];
  /** Expected application package name, e.g. "com.example.bank". */
  packageName: string;
  /** SHA-256 digests (hex, any case, colons allowed) of your app signing certificate(s). */
  signingCertDigests: string[];
  /** Revocation list. Pass `false` only in tests; production must check revocation. */
  revocationList: RevocationList | false;
  /** Default: ['TrustedEnvironment', 'StrongBox']. */
  allowedSecurityLevels?: AndroidSecurityLevel[];
  /** Default: ['Verified']. */
  allowedBootStates?: AndroidBootState[];
  /** Default: true. */
  requireLockedBootloader?: boolean;
  /** Minimum OS patch level as YYYYMM (e.g. 202501). Optional. */
  minOsPatchLevel?: number;
  /** Default: true. Set false only if you see real devices with placeholder leaf validity dates. */
  checkLeafValidity?: boolean;
  now?: Date;
}

export interface AndroidUserAuth {
  /** True when the key requires user authentication before use. */
  required: boolean;
  /** Raw userAuthType bitmask (1 = password/PIN, 2 = biometric). */
  type?: number;
  /** Seconds the key stays usable after authentication; 0 or absent means every use. */
  timeoutSeconds?: number;
}

export interface AndroidKeyAttestationResult {
  /** Attested public key (SPKI, PEM). Store it against the user and device. */
  publicKeyPem: string;
  attestationVersion: number;
  securityLevel: AndroidSecurityLevel;
  bootState: AndroidBootState;
  deviceLocked: boolean;
  osPatchLevel?: number;
  vendorPatchLevel?: number;
  packageNames: string[];
  signingCertDigests: string[];
  userAuth: AndroidUserAuth;
}

const LEVELS: Record<number, AndroidSecurityLevel> = {
  [SecurityLevel.software]: 'Software',
  [SecurityLevel.trustedEnvironment]: 'TrustedEnvironment',
  [SecurityLevel.strongBox]: 'StrongBox',
};

const BOOT: Record<number, AndroidBootState> = {
  [VerifiedBootState.verified]: 'Verified',
  [VerifiedBootState.selfSigned]: 'SelfSigned',
  [VerifiedBootState.unverified]: 'Unverified',
  [VerifiedBootState.failed]: 'Failed',
};

/** asn1-schema yields either OctetString objects or raw ArrayBuffers depending on the field. */
function octets(v: unknown): Buffer {
  if (v instanceof ArrayBuffer) return Buffer.from(v);
  if (v && typeof v === 'object' && (v as { buffer?: unknown }).buffer instanceof ArrayBuffer) {
    return Buffer.from((v as { buffer: ArrayBuffer }).buffer);
  }
  throw new AttestKitError('INVALID_INPUT', 'Unexpected ASN.1 value');
}

function normaliseDigest(d: string): string {
  return d.replace(/[:\s]/g, '').toLowerCase();
}

function find(list: NonStandardAuthorizationList, key: keyof AuthorizationList): unknown {
  return list.findProperty(key);
}

function has(list: NonStandardAuthorizationList, key: string): boolean {
  return list.some((a) => Object.prototype.hasOwnProperty.call(a, key) && (a as unknown as Record<string, unknown>)[key] !== undefined);
}

/**
 * Verifies an Android Keystore key attestation certificate chain.
 * Run this on your server only. Throws AttestKitError on any failure.
 */
export function verifyAndroidKeyAttestation(opts: AndroidKeyAttestationOptions): AndroidKeyAttestationResult {
  const now = opts.now ?? new Date();
  if (!opts.certificateChain?.length) throw new AttestKitError('INVALID_INPUT', 'certificateChain is empty');
  if (!opts.packageName) throw new AttestKitError('INVALID_INPUT', 'packageName is required');
  if (!opts.signingCertDigests?.length) throw new AttestKitError('INVALID_INPUT', 'signingCertDigests is required');
  if (opts.revocationList === undefined) {
    throw new AttestKitError('INVALID_INPUT', 'revocationList is required (pass false only in tests)');
  }

  const ders = opts.certificateChain.map((c, i) => toBuffer(c, `certificateChain[${i}]`));
  const chain = ders.map((d, i) => parseCert(d, `certificateChain[${i}]`));
  verifyChain(chain, parseRoots(opts.trustedRoots), { now, checkLeafValidity: opts.checkLeafValidity ?? true });

  if (opts.revocationList) {
    for (let i = 0; i < chain.length; i++) {
      const entry = opts.revocationList.get(normalisedSerial(chain[i]!));
      if (entry) throw new AttestKitError('CERT_REVOKED', `Certificate #${i} is ${entry.status}${entry.reason ? ` (${entry.reason})` : ''}`);
    }
  }

  // Only the extension closest to the root was produced by secure hardware. It must be on the leaf,
  // otherwise someone appended certificates below the real attestation certificate.
  const kdExts = ders.map((d) => getExtension(d, id_ce_keyDescription));
  let attIndex = -1;
  for (let i = kdExts.length - 1; i >= 0; i--) {
    if (kdExts[i]) {
      attIndex = i;
      break;
    }
  }
  if (attIndex === -1) throw new AttestKitError('EXTENSION_MISSING', 'No key attestation extension in chain');
  if (attIndex !== 0) throw new AttestKitError('CHAIN_INVALID', 'Key attestation extension is not on the leaf certificate');
  const provIndex = ders.findIndex((d) => getExtension(d, ID_PROVISIONING_INFO) !== undefined);
  if (provIndex !== -1 && provIndex !== attIndex + 1) {
    throw new AttestKitError('CHAIN_INVALID', 'Provisioning info extension is not directly above the attestation certificate');
  }

  let kd: NonStandardKeyDescription;
  try {
    kd = AsnConvert.parse(kdExts[0]!, NonStandardKeyDescription);
  } catch {
    throw new AttestKitError('EXTENSION_MISSING', 'Key attestation extension could not be parsed');
  }

  if (!bytesEqual(octets(kd.attestationChallenge), toBuffer(opts.challenge, 'challenge'))) {
    throw new AttestKitError('CHALLENGE_MISMATCH', 'Attestation challenge does not match the issued challenge');
  }

  const securityLevel = LEVELS[kd.attestationSecurityLevel];
  const allowedLevels = opts.allowedSecurityLevels ?? ['TrustedEnvironment', 'StrongBox'];
  if (!securityLevel || !allowedLevels.includes(securityLevel)) {
    throw new AttestKitError('SECURITY_LEVEL_REJECTED', `Security level ${securityLevel ?? kd.attestationSecurityLevel} is not allowed`);
  }
  const keymintLevel = LEVELS[kd.keymasterSecurityLevel];
  if (!keymintLevel || !allowedLevels.includes(keymintLevel)) {
    throw new AttestKitError('SECURITY_LEVEL_REJECTED', `KeyMint security level ${keymintLevel ?? kd.keymasterSecurityLevel} is not allowed`);
  }

  const hw = kd.teeEnforced;
  const sw = kd.softwareEnforced;

  const rot = find(hw, 'rootOfTrust') as RootOfTrust | undefined;
  if (!rot) throw new AttestKitError('BOOT_STATE_REJECTED', 'Root of trust is missing from hardware-enforced data');
  const bootState = BOOT[rot.verifiedBootState];
  const allowedBoot = opts.allowedBootStates ?? ['Verified'];
  if (!bootState || !allowedBoot.includes(bootState)) {
    throw new AttestKitError('BOOT_STATE_REJECTED', `Verified boot state ${bootState ?? rot.verifiedBootState} is not allowed`);
  }
  if ((opts.requireLockedBootloader ?? true) && !rot.deviceLocked) {
    throw new AttestKitError('BOOTLOADER_UNLOCKED', 'Bootloader is unlocked');
  }

  const osPatchLevel = (find(hw, 'osPatchLevel') ?? find(sw, 'osPatchLevel')) as number | undefined;
  const vendorPatchLevel = (find(hw, 'vendorPatchLevel') ?? find(sw, 'vendorPatchLevel')) as number | undefined;
  if (opts.minOsPatchLevel !== undefined) {
    // osPatchLevel is YYYYMM; vendor/boot levels are YYYYMMDD.
    if (osPatchLevel === undefined || osPatchLevel < opts.minOsPatchLevel) {
      throw new AttestKitError('PATCH_LEVEL_TOO_OLD', `OS patch level ${osPatchLevel ?? 'unknown'} is older than ${opts.minOsPatchLevel}`);
    }
  }

  const appIdRaw = find(sw, 'attestationApplicationId') ?? find(hw, 'attestationApplicationId');
  if (!appIdRaw) throw new AttestKitError('APP_ID_MISMATCH', 'attestationApplicationId is missing');
  let appId: AttestationApplicationId;
  try {
    appId = AsnConvert.parse(new Uint8Array(octets(appIdRaw)), AttestationApplicationId);
  } catch {
    throw new AttestKitError('APP_ID_MISMATCH', 'attestationApplicationId could not be parsed');
  }
  const packageNames = appId.packageInfos.map((p) => octets(p.packageName).toString('utf8'));
  if (packageNames.length !== 1 || packageNames[0] !== opts.packageName) {
    // More than one package means a shared UID; reject to avoid another app sharing the key.
    throw new AttestKitError('APP_ID_MISMATCH', `Package ${packageNames.join(',')} does not match ${opts.packageName}`);
  }
  const digests = appId.signatureDigests.map((d) => hex(octets(d)));
  const expected = opts.signingCertDigests.map(normaliseDigest);
  if (!digests.length || !digests.every((d) => expected.includes(d))) {
    throw new AttestKitError('SIGNING_CERT_MISMATCH', 'App signing certificate digest does not match');
  }

  const userAuthType = find(hw, 'userAuthType') as number | undefined;
  const authTimeout = find(hw, 'authTimeout') as number | undefined;
  const userAuth: AndroidUserAuth = {
    required: !has(hw, 'noAuthRequired') && userAuthType !== undefined,
    type: userAuthType,
    timeoutSeconds: authTimeout,
  };

  const leaf = chain[0] as NodeX509;
  return {
    publicKeyPem: leaf.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    attestationVersion: kd.attestationVersion,
    securityLevel,
    bootState,
    deviceLocked: rot.deviceLocked,
    osPatchLevel,
    vendorPatchLevel,
    packageNames,
    signingCertDigests: digests,
    userAuth,
  };
}
