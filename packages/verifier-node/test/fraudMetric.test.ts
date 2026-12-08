import { describe, it, expect } from 'vitest';
import { refreshFraudMetricReceipt, APP_ATTEST_DATA_DEVELOPMENT } from '../src/index.js';

describe('refreshFraudMetricReceipt', () => {
  it('sends the receipt as base64 with the JWT in Authorization', async () => {
    let seen: { url: string; auth: string | null; body: string } | undefined;
    const fetchImpl = (async (url: string, init: RequestInit) => {
      seen = { url, auth: new Headers(init.headers).get('authorization'), body: String(init.body) };
      return new Response(Buffer.from('new-receipt').toString('base64'), { status: 200 });
    }) as unknown as typeof fetch;
    const r = await refreshFraudMetricReceipt({ receipt: Buffer.from('old'), authToken: 'jwt', environment: 'development', fetchImpl });
    expect(seen).toEqual({ url: APP_ATTEST_DATA_DEVELOPMENT, auth: 'jwt', body: Buffer.from('old').toString('base64') });
    expect(r).toEqual({ status: 'updated', receipt: Buffer.from('new-receipt') });
  });

  it('maps 304, 404 and errors', async () => {
    const f = (status: number) => (async () => new Response(status === 304 ? null : '', { status })) as unknown as typeof fetch;
    const opts = { receipt: Buffer.from('r'), authToken: 'jwt', environment: 'production' as const };
    expect(await refreshFraudMetricReceipt({ ...opts, fetchImpl: f(304) })).toEqual({ status: 'not-modified' });
    expect(await refreshFraudMetricReceipt({ ...opts, fetchImpl: f(404) })).toEqual({ status: 'no-data' });
    await expect(refreshFraudMetricReceipt({ ...opts, fetchImpl: f(401) })).rejects.toMatchObject({ code: 'UPSTREAM_ERROR' });
  });
});
