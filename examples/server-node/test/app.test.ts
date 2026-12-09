import { describe, it, expect } from 'vitest';
import { buildApp } from '../src/app.js';

describe('example server', () => {
  it('issues challenges', async () => {
    const app = buildApp({ devMode: false });
    const res = await app.inject({ method: 'POST', url: '/v1/challenge' });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.challengeId).toBeTypeOf('string');
    expect(Buffer.from(body.challenge, 'base64url').length).toBe(32);
  });

  it('rejects an unknown or reused challenge', async () => {
    const app = buildApp({ devMode: false, ios: { teamId: 'T', bundleId: 'b', appleRoot: 'x' } });
    const res = await app.inject({ method: 'POST', url: '/v1/ios/register', payload: { userId: 'u', challengeId: 'nope', keyId: 'aa', attestation: 'aa' } });
    expect(res.statusCode).toBe(401);
    expect(res.json().code).toBe('CHALLENGE_UNKNOWN');
  });

  it('reports unconfigured platforms', async () => {
    const app = buildApp({ devMode: false });
    const res = await app.inject({ method: 'POST', url: '/v1/android/register', payload: { userId: 'u', challengeId: 'c', certificateChain: ['a', 'b'] } });
    expect(res.statusCode).toBe(501);
  });

  it('validates request bodies', async () => {
    const app = buildApp({ devMode: false });
    const res = await app.inject({ method: 'POST', url: '/v1/android/verify', payload: { userId: 'u' } });
    expect(res.statusCode).toBe(400);
  });
});
