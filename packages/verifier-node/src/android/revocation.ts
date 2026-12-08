import { AttestKitError } from '../errors.js';

/** Google's published status list for Android attestation keys. */
export const GOOGLE_ATTESTATION_STATUS_URL = 'https://android.googleapis.com/attestation/status';

export interface RevocationEntry {
  status: string; // e.g. REVOKED, SUSPENDED
  reason?: string;
  [k: string]: unknown;
}

/** Lookup of revoked/suspended serial numbers (lowercase hex, no leading zeros). */
export interface RevocationList {
  get(serial: string): RevocationEntry | undefined;
}

export function revocationListFromJson(json: unknown): RevocationList {
  const entries = (json as { entries?: Record<string, RevocationEntry> } | null)?.entries;
  if (!entries || typeof entries !== 'object') {
    throw new AttestKitError('UPSTREAM_ERROR', 'Revocation list has no "entries" object');
  }
  const map = new Map<string, RevocationEntry>();
  for (const [serial, entry] of Object.entries(entries)) {
    map.set(serial.toLowerCase().replace(/^0+(?=.)/, ''), entry);
  }
  return { get: (serial) => map.get(serial) };
}

export interface CachedRevocationOptions {
  /** How long a downloaded list is reused. Default 1 hour. */
  ttlMs?: number;
  url?: string;
  fetchImpl?: typeof fetch;
}

/**
 * Downloads Google's revocation list and caches it in memory.
 * If a refresh fails and a previous copy exists, the previous copy is kept and the error is reported via `onError`.
 */
export class CachedRevocationList {
  private list: RevocationList | undefined;
  private fetchedAt = 0;
  private readonly ttlMs: number;
  private readonly url: string;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: CachedRevocationOptions = {}, private readonly onError?: (e: unknown) => void) {
    this.ttlMs = opts.ttlMs ?? 3_600_000;
    this.url = opts.url ?? GOOGLE_ATTESTATION_STATUS_URL;
    this.fetchImpl = opts.fetchImpl ?? fetch;
  }

  async get(): Promise<RevocationList> {
    if (this.list && Date.now() - this.fetchedAt < this.ttlMs) return this.list;
    try {
      const res = await this.fetchImpl(this.url, { headers: { 'cache-control': 'no-cache' } });
      if (!res.ok) throw new AttestKitError('UPSTREAM_ERROR', `Revocation list download failed: HTTP ${res.status}`);
      this.list = revocationListFromJson(await res.json());
      this.fetchedAt = Date.now();
    } catch (e) {
      if (!this.list) throw e instanceof AttestKitError ? e : new AttestKitError('UPSTREAM_ERROR', 'Revocation list download failed');
      this.onError?.(e);
    }
    return this.list;
  }
}
