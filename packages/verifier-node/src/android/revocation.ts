import { AttestKitError } from '../errors.js';

/** Google's published status list for Android attestation keys. */
export const GOOGLE_ATTESTATION_STATUS_URL = 'https://android.googleapis.com/attestation/status';

export interface RevocationEntry {
  /** "REVOKED" or "SUSPENDED". Both are treated as not trusted. */
  status: string;
  /** Optional, e.g. "KEY_COMPROMISE". */
  reason?: string;
  [k: string]: unknown;
}

/** Lookup by certificate serial number (lowercase hex, leading zeros stripped). */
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
  /** Fallback refresh interval when the response has no Cache-Control max-age. Default 1 hour. */
  ttlMs?: number;
  /**
   * After this long without a successful refresh, `get()` fails instead of serving an old list,
   * so blocking Google cannot freeze revocation. Default 24 hours.
   */
  maxStaleMs?: number;
  url?: string;
  fetchImpl?: typeof fetch;
  /** Download timeout. Default 10 seconds. */
  timeoutMs?: number;
  /** Called when a refresh fails but a still-acceptable cached copy is served. */
  onRefreshError?: (e: unknown) => void;
  /**
   * After a failed refresh, serve the cached copy for this long before trying again, so an
   * outage doesn't add a download attempt (up to `timeoutMs`) to every call. Default 1 minute.
   */
  retryAfterMs?: number;
}

/**
 * Downloads Google's revocation list and caches it in memory, refreshing as the response's
 * Cache-Control header allows. Concurrent callers share one download.
 */
export class CachedRevocationList {
  private list: RevocationList | undefined;
  private fetchedAt = 0;
  private freshForMs: number;
  private inflight: Promise<void> | undefined;
  private lastFailureAt = Number.NEGATIVE_INFINITY;
  private readonly maxStaleMs: number;
  private readonly retryAfterMs: number;
  private readonly url: string;
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly opts: CachedRevocationOptions = {}) {
    this.freshForMs = opts.ttlMs ?? 3_600_000;
    this.maxStaleMs = opts.maxStaleMs ?? 86_400_000;
    this.retryAfterMs = opts.retryAfterMs ?? 60_000;
    this.url = opts.url ?? GOOGLE_ATTESTATION_STATUS_URL;
    this.fetchImpl = opts.fetchImpl ?? fetch;
  }

  async get(now = Date.now()): Promise<RevocationList> {
    if (this.list && now - this.fetchedAt < this.freshForMs) return this.list;
    const stillAcceptable = this.list !== undefined && now - this.fetchedAt < this.maxStaleMs;
    if (stillAcceptable && now - this.lastFailureAt < this.retryAfterMs) return this.list!;
    try {
      this.inflight ??= this.refresh().finally(() => {
        this.inflight = undefined;
      });
      await this.inflight;
    } catch (e) {
      this.lastFailureAt = now;
      if (this.list && now - this.fetchedAt < this.maxStaleMs) {
        this.opts.onRefreshError?.(e);
        return this.list;
      }
      throw e instanceof AttestKitError ? e : new AttestKitError('UPSTREAM_ERROR', 'Revocation list download failed');
    }
    return this.list!;
  }

  private async refresh(): Promise<void> {
    const res = await this.fetchImpl(this.url, { signal: AbortSignal.timeout(this.opts.timeoutMs ?? 10_000) });
    if (!res.ok) throw new AttestKitError('UPSTREAM_ERROR', `Revocation list download failed: HTTP ${res.status}`);
    const list = revocationListFromJson(await res.json());
    const maxAge = /max-age=(\d+)/.exec(res.headers.get('cache-control') ?? '')?.[1];
    this.freshForMs = maxAge ? Number(maxAge) * 1000 : (this.opts.ttlMs ?? 3_600_000);
    this.list = list;
    this.fetchedAt = Date.now();
  }
}
