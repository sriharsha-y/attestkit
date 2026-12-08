import { AttestKitError } from '../errors.js';

/** The decoded Play Integrity payload (`tokenPayloadExternal`). Only the fields AttestKit reads are typed. */
export interface PlayIntegrityPayload {
  requestDetails?: {
    requestPackageName?: string;
    requestHash?: string;
    nonce?: string;
    timestampMillis?: string | number;
  };
  appIntegrity?: {
    appRecognitionVerdict?: string;
    packageName?: string;
    certificateSha256Digest?: string[];
    versionCode?: string | number;
  };
  deviceIntegrity?: {
    deviceRecognitionVerdict?: string[];
    [k: string]: unknown;
  };
  accountDetails?: {
    appLicensingVerdict?: string;
  };
  environmentDetails?: Record<string, unknown>;
  [k: string]: unknown;
}

export interface DecodeOptions {
  /** Android package name the token was requested for. */
  packageName: string;
  /** Returns an OAuth access token with scope https://www.googleapis.com/auth/playintegrity. See googleAccessTokenProvider(). */
  getAccessToken: () => Promise<string>;
  fetchImpl?: typeof fetch;
}

/** Asks Google to decrypt and verify an integrity token (standard or Google-managed classic tokens). */
export async function decodePlayIntegrityToken(token: string, opts: DecodeOptions): Promise<PlayIntegrityPayload> {
  if (!token) throw new AttestKitError('INVALID_INPUT', 'Integrity token is empty');
  if (!/^[A-Za-z0-9._]+$/.test(opts.packageName)) throw new AttestKitError('INVALID_INPUT', 'packageName is invalid');
  const f = opts.fetchImpl ?? fetch;
  const res = await f(`https://playintegrity.googleapis.com/v1/${opts.packageName}:decodeIntegrityToken`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${await opts.getAccessToken()}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ integrity_token: token }),
  });
  if (!res.ok) throw new AttestKitError('UPSTREAM_ERROR', `Play Integrity decode failed: HTTP ${res.status}`);
  const body = (await res.json()) as { tokenPayloadExternal?: PlayIntegrityPayload };
  if (!body.tokenPayloadExternal) throw new AttestKitError('UPSTREAM_ERROR', 'Play Integrity response has no payload');
  return body.tokenPayloadExternal;
}

/**
 * Creates a token provider backed by google-auth-library (optional peer dependency).
 * Credentials come from GOOGLE_APPLICATION_CREDENTIALS or the runtime's default service account.
 */
export async function googleAccessTokenProvider(): Promise<() => Promise<string>> {
  let mod: typeof import('google-auth-library');
  try {
    mod = await import('google-auth-library');
  } catch {
    throw new AttestKitError('INVALID_INPUT', 'Install google-auth-library to decode Play Integrity tokens');
  }
  const auth = new mod.GoogleAuth({ scopes: ['https://www.googleapis.com/auth/playintegrity'] });
  return async () => {
    const t = await auth.getAccessToken();
    if (!t) throw new AttestKitError('UPSTREAM_ERROR', 'Could not obtain a Google access token');
    return t;
  };
}

export type DeviceLabel = 'MEETS_BASIC_INTEGRITY' | 'MEETS_DEVICE_INTEGRITY' | 'MEETS_STRONG_INTEGRITY' | 'MEETS_VIRTUAL_INTEGRITY';

export interface PlayIntegrityPolicy {
  packageName: string;
  /** Standard requests: the requestHash the app sent (base64url SHA-256 of buildClientData). */
  expectedRequestHash?: string;
  /** Classic requests: the nonce the app sent. */
  expectedNonce?: string;
  /** Maximum token age. Default 5 minutes. */
  maxAgeMs?: number;
  /** Default true: appRecognitionVerdict must be PLAY_RECOGNIZED. */
  requirePlayRecognized?: boolean;
  /** Optional: SHA-256 digests (base64url, as Google reports them) of your signing certificate. */
  certificateSha256Digests?: string[];
  /** Labels that must all be present. Default ['MEETS_DEVICE_INTEGRITY']. */
  requiredDeviceLabels?: DeviceLabel[];
  /** Default false. */
  requireLicensed?: boolean;
  now?: number;
}

export interface PlayIntegrityDecision {
  ok: boolean;
  /** Human-readable reasons for each failed rule. Empty when ok. */
  reasons: string[];
  payload: PlayIntegrityPayload;
}

/**
 * Applies your policy to a decoded verdict. Request details are checked first:
 * if the verdict is not for this request, nothing else in it is trusted.
 */
export function evaluatePlayIntegrity(payload: PlayIntegrityPayload, policy: PlayIntegrityPolicy): PlayIntegrityDecision {
  const reasons: string[] = [];
  const rd = payload.requestDetails ?? {};

  if (rd.requestPackageName !== policy.packageName) reasons.push('requestPackageName does not match');
  if (policy.expectedRequestHash === undefined && policy.expectedNonce === undefined) {
    reasons.push('policy must set expectedRequestHash or expectedNonce');
  }
  if (policy.expectedRequestHash !== undefined && rd.requestHash !== policy.expectedRequestHash) reasons.push('requestHash does not match');
  if (policy.expectedNonce !== undefined && rd.nonce !== policy.expectedNonce) reasons.push('nonce does not match');

  const ts = Number(rd.timestampMillis);
  const now = policy.now ?? Date.now();
  const maxAge = policy.maxAgeMs ?? 300_000;
  if (!Number.isFinite(ts)) reasons.push('timestamp missing');
  else if (now - ts > maxAge || ts - now > 60_000) reasons.push('token is not fresh');

  if (reasons.length) return { ok: false, reasons, payload };

  const ai = payload.appIntegrity ?? {};
  if ((policy.requirePlayRecognized ?? true) && ai.appRecognitionVerdict !== 'PLAY_RECOGNIZED') {
    reasons.push(`appRecognitionVerdict is ${ai.appRecognitionVerdict ?? 'missing'}`);
  }
  if (ai.packageName !== undefined && ai.packageName !== policy.packageName) reasons.push('appIntegrity.packageName does not match');
  if (policy.certificateSha256Digests?.length) {
    const got = ai.certificateSha256Digest ?? [];
    if (!got.length || !got.every((d) => policy.certificateSha256Digests!.includes(d))) reasons.push('signing certificate digest does not match');
  }

  const labels = payload.deviceIntegrity?.deviceRecognitionVerdict ?? [];
  for (const l of policy.requiredDeviceLabels ?? ['MEETS_DEVICE_INTEGRITY']) {
    if (!labels.includes(l)) reasons.push(`device label ${l} missing`);
  }

  if (policy.requireLicensed && payload.accountDetails?.appLicensingVerdict !== 'LICENSED') {
    reasons.push(`appLicensingVerdict is ${payload.accountDetails?.appLicensingVerdict ?? 'missing'}`);
  }

  return { ok: reasons.length === 0, reasons, payload };
}
