import "reflect-metadata";
import { describe, it, expect } from 'vitest';
import { buildClientData } from '@attestkit/verifier';
import { buildApp } from '../src/app.js';
import { newPki, appAttestation, appAssertion, der } from '../../../packages/verifier-node/test/helpers.js';

const teamId = 'ABCDE12345';
const bundleId = 'com.example.app';
const appId = `${teamId}.${bundleId}`;

describe('example server, iOS end to end', () => {
  it('registers, verifies, rejects replay and re-registration', async () => {
    const pki = await newPki('Apple');
    const app = buildApp({ devMode: false, ios: { teamId, bundleId, appleRoot: pki.root.toString('pem') } });
    const challenge = async () => (await app.inject({ method: 'POST', url: '/v1/challenge' })).json() as { challengeId: string; challenge: string };

    const c1 = await challenge();
    const a = await appAttestation(pki, { appId, challenge: Buffer.from(c1.challenge, 'base64url') });
    const reg = await app.inject({
      method: 'POST',
      url: '/v1/ios/register',
      payload: { userId: 'alice', challengeId: c1.challengeId, keyId: a.keyId.toString('base64'), attestation: a.attestation.toString('base64') },
    });
    expect(reg.json()).toEqual({ ok: true, environment: 'production' });

    const c2 = await challenge();
    const body = '{"payee":"X","amount":100}';
    const assertion = appAssertion(a.key, { appId, counter: 1, clientData: buildClientData(body, c2.challenge) }).toString('base64');
    const payload = { userId: 'alice', challengeId: c2.challengeId, body, assertion };
    expect((await app.inject({ method: 'POST', url: '/v1/ios/verify', payload })).json()).toEqual({ ok: true });

    // Replaying the same request reuses a consumed challenge.
    const replay = await app.inject({ method: 'POST', url: '/v1/ios/verify', payload });
    expect(replay.statusCode).toBe(401);
    expect(replay.json().code).toBe('CHALLENGE_UNKNOWN');

    // Someone else can't register over alice.
    const c3 = await challenge();
    const b = await appAttestation(pki, { appId, challenge: Buffer.from(c3.challenge, 'base64url') });
    const takeover = await app.inject({
      method: 'POST',
      url: '/v1/ios/register',
      payload: { userId: 'alice', challengeId: c3.challengeId, keyId: b.keyId.toString('base64'), attestation: b.attestation.toString('base64') },
    });
    expect(takeover.statusCode).toBe(409);
  });
});
