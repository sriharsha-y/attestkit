import { AttestKitError } from '../errors.js';

export const APP_ATTEST_DATA_PRODUCTION = 'https://data.appattest.apple.com/v1/attestationData';
export const APP_ATTEST_DATA_DEVELOPMENT = 'https://data-development.appattest.apple.com/v1/attestationData';

export interface FraudMetricOptions {
  /** Latest receipt you hold (from the attestation, or the last refresh). */
  receipt: Uint8Array;
  /** DeviceCheck authentication JWT (ES256, signed with your DeviceCheck key). */
  authToken: string;
  environment: 'production' | 'development';
  fetchImpl?: typeof fetch;
  /** Request timeout. Default 10 seconds. */
  timeoutMs?: number;
}

export type FraudMetricResult =
  | { status: 'updated'; receipt: Buffer }
  | { status: 'not-modified' } // HTTP 304: too early to refresh
  | { status: 'no-data' }; // HTTP 404: Apple no longer holds data for this receipt

/**
 * Exchanges a receipt for a new one that carries the fraud metric.
 * Parse the returned PKCS#7 receipt to read the metric; keep it and refresh before it expires.
 */
export async function refreshFraudMetricReceipt(opts: FraudMetricOptions): Promise<FraudMetricResult> {
  const f = opts.fetchImpl ?? fetch;
  const url = opts.environment === 'production' ? APP_ATTEST_DATA_PRODUCTION : APP_ATTEST_DATA_DEVELOPMENT;
  let res: Response;
  try {
    res = await f(url, {
      method: 'POST',
      headers: { authorization: opts.authToken },
      body: Buffer.from(opts.receipt).toString('base64'),
      signal: AbortSignal.timeout(opts.timeoutMs ?? 10_000),
    });
  } catch (err) {
    throw new AttestKitError('UPSTREAM_ERROR', `App Attest data request failed: ${(err as Error).message}`);
  }
  if (res.status === 304) return { status: 'not-modified' };
  if (res.status === 404) return { status: 'no-data' };
  if (!res.ok) throw new AttestKitError('UPSTREAM_ERROR', `App Attest data request failed: HTTP ${res.status}`);
  const text = (await res.text()).trim();
  return { status: 'updated', receipt: Buffer.from(text, 'base64') };
}
