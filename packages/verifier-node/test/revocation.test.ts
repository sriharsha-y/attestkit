import { describe, it, expect } from 'vitest';
import { CachedRevocationList, revocationListFromJson } from '../src/index.js';

const ok = (body: unknown, cacheControl?: string) =>
  new Response(JSON.stringify(body), { status: 200, headers: cacheControl ? { 'cache-control': cacheControl } : {} });

describe('revocation list', () => {
  it('normalises serials with leading zeros and keeps SUSPENDED entries', () => {
    const list = revocationListFromJson({ entries: { '00ff01': { status: 'SUSPENDED' } } });
    expect(list.get('ff01')?.status).toBe('SUSPENDED');
  });

  it('shares one download between concurrent callers and honours max-age', async () => {
    let calls = 0;
    const fetchImpl = (async () => {
      calls++;
      return ok({ entries: {} }, 'public, max-age=60');
    }) as unknown as typeof fetch;
    const c = new CachedRevocationList({ fetchImpl });
    await Promise.all([c.get(), c.get(), c.get()]);
    expect(calls).toBe(1);
    await c.get(Date.now() + 30_000);
    expect(calls).toBe(1);
    await c.get(Date.now() + 61_000);
    expect(calls).toBe(2);
  });

  it('serves a stale copy only up to maxStaleMs, then fails', async () => {
    let fail = false;
    const fetchImpl = (async () => (fail ? new Response('', { status: 503 }) : ok({ entries: {} }, 'max-age=1'))) as unknown as typeof fetch;
    const errors: unknown[] = [];
    const c = new CachedRevocationList({ fetchImpl, maxStaleMs: 10_000, onRefreshError: (e) => errors.push(e) });
    await c.get();
    fail = true;
    await expect(c.get(Date.now() + 5_000)).resolves.toBeDefined();
    expect(errors.length).toBe(1);
    await expect(c.get(Date.now() + 20_000)).rejects.toMatchObject({ code: 'UPSTREAM_ERROR' });
  });

  it('waits retryAfterMs after a failed refresh before trying again', async () => {
    let calls = 0;
    let fail = false;
    const fetchImpl = (async () => {
      calls++;
      return fail ? new Response('', { status: 503 }) : ok({ entries: {} }, 'max-age=1');
    }) as unknown as typeof fetch;
    const errors: unknown[] = [];
    const c = new CachedRevocationList({ fetchImpl, retryAfterMs: 60_000, onRefreshError: (e) => errors.push(e) });
    const t0 = Date.now();
    await c.get(t0);
    fail = true;
    await c.get(t0 + 5_000); // fails, serves the cached copy
    await c.get(t0 + 6_000); // within retryAfterMs: no new attempt
    await c.get(t0 + 30_000);
    expect(calls).toBe(2);
    expect(errors.length).toBe(1);
    fail = false;
    await c.get(t0 + 70_000); // retry window over: refreshes again
    expect(calls).toBe(3);
  });

  it('fails when nothing was ever downloaded', async () => {
    const fetchImpl = (async () => new Response('', { status: 500 })) as unknown as typeof fetch;
    await expect(new CachedRevocationList({ fetchImpl }).get()).rejects.toMatchObject({ code: 'UPSTREAM_ERROR' });
  });
});
