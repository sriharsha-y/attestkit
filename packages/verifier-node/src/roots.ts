import { X509Certificate, createHash } from 'node:crypto';
import { AttestKitError } from './errors.js';

/** Google publishes the current Android attestation roots here as a JSON array of PEM strings. */
export const GOOGLE_ATTESTATION_ROOTS_URL = 'https://android.googleapis.com/attestation/root';
/** Apple's App Attestation root certificate. */
export const APPLE_APP_ATTEST_ROOT_URL = 'https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem';

/**
 * Downloads Google's attestation roots. Prefer pinning roots in your deployment
 * (see the attestkit-fetch-roots command) and comparing fingerprints with Google's docs;
 * use this only to refresh that pinned set.
 */
export async function fetchGoogleAttestationRoots(fetchImpl: typeof fetch = fetch): Promise<string[]> {
  const res = await fetchImpl(GOOGLE_ATTESTATION_ROOTS_URL);
  if (!res.ok) throw new AttestKitError('UPSTREAM_ERROR', `Root download failed: HTTP ${res.status}`);
  const json = (await res.json()) as unknown;
  if (!Array.isArray(json) || !json.every((p) => typeof p === 'string')) {
    throw new AttestKitError('UPSTREAM_ERROR', 'Unexpected root list format');
  }
  return json as string[];
}

/** SHA-256 fingerprint of a certificate (uppercase hex with colons), for comparing with published values. */
export function certificateFingerprint(pemOrDer: string | Uint8Array): string {
  const c = new X509Certificate(typeof pemOrDer === 'string' ? pemOrDer : Buffer.from(pemOrDer));
  return createHash('sha256').update(c.raw).digest('hex').toUpperCase().match(/../g)!.join(':');
}
