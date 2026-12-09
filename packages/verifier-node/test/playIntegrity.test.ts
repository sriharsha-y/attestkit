import { describe, it, expect } from 'vitest';
import { evaluatePlayIntegrity, decodePlayIntegrityToken, PlayIntegrityPayload } from '../src/index.js';

const now = 1_800_000_000_000;
const good: PlayIntegrityPayload = {
  requestDetails: { requestPackageName: 'com.example.app', requestHash: 'abc', timestampMillis: String(now - 1000) },
  appIntegrity: { appRecognitionVerdict: 'PLAY_RECOGNIZED', packageName: 'com.example.app', certificateSha256Digest: ['d1'] },
  deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_DEVICE_INTEGRITY'] },
  accountDetails: { appLicensingVerdict: 'LICENSED' },
};
const policy = { packageName: 'com.example.app', expectedRequestHash: 'abc', now };

describe('evaluatePlayIntegrity', () => {
  it('accepts a matching verdict', () => {
    expect(evaluatePlayIntegrity(good, policy)).toMatchObject({ ok: true, reasons: [] });
  });

  it('checks request details before trusting anything else', () => {
    const d = evaluatePlayIntegrity({ ...good, appIntegrity: { appRecognitionVerdict: 'UNRECOGNIZED_VERSION' } }, { ...policy, expectedRequestHash: 'other' });
    expect(d.ok).toBe(false);
    expect(d.reasons).toEqual(['requestHash does not match']);
  });

  it('rejects stale tokens and wrong packages', () => {
    expect(evaluatePlayIntegrity(good, { ...policy, now: now + 600_000 }).reasons).toContain('token is not fresh');
    expect(evaluatePlayIntegrity(good, { ...policy, packageName: 'com.other' }).reasons).toContain('requestPackageName does not match');
  });

  it('rejects unrecognized apps, missing labels and licence when required', () => {
    const bad: PlayIntegrityPayload = {
      ...good,
      appIntegrity: { appRecognitionVerdict: 'UNRECOGNIZED_VERSION' },
      deviceIntegrity: { deviceRecognitionVerdict: [] },
      accountDetails: { appLicensingVerdict: 'UNLICENSED' },
    };
    const d = evaluatePlayIntegrity(bad, { ...policy, requireLicensed: true });
    expect(d.ok).toBe(false);
    expect(d.reasons).toEqual(['appRecognitionVerdict is UNRECOGNIZED_VERSION', 'device label MEETS_DEVICE_INTEGRITY missing', 'appLicensingVerdict is UNLICENSED']);
  });

  it('requires an expected hash or nonce', () => {
    expect(evaluatePlayIntegrity(good, { packageName: 'com.example.app', now }).ok).toBe(false);
  });

  it('can require the strong label', () => {
    expect(evaluatePlayIntegrity(good, { ...policy, requiredDeviceLabels: ['MEETS_STRONG_INTEGRITY'] }).ok).toBe(false);
  });
});

describe('decodePlayIntegrityToken', () => {
  it('maps a non-JSON or empty response to UPSTREAM_ERROR', async () => {
    for (const text of ['<html>proxy error</html>', 'null', '[]', '{}']) {
      const fetchImpl = (async () => new Response(text, { status: 200 })) as unknown as typeof fetch;
      await expect(
        decodePlayIntegrityToken('tok', { packageName: 'com.example.app', getAccessToken: async () => 'at', fetchImpl }),
      ).rejects.toMatchObject({ code: 'UPSTREAM_ERROR' });
    }
  });

  it('posts the token to Google and returns the payload', async () => {
    let url = '';
    let body = '';
    const fetchImpl = (async (u: string, init: RequestInit) => {
      url = u;
      body = String(init.body);
      return new Response(JSON.stringify({ tokenPayloadExternal: good }), { status: 200 });
    }) as unknown as typeof fetch;
    const p = await decodePlayIntegrityToken('tok', { packageName: 'com.example.app', getAccessToken: async () => 'at', fetchImpl });
    expect(url).toBe('https://playintegrity.googleapis.com/v1/com.example.app:decodeIntegrityToken');
    expect(JSON.parse(body)).toEqual({ integrityToken: 'tok' });
    expect(p).toEqual(good);
  });
});

describe('evaluatePlayIntegrity edge cases', () => {
  it('rejects timestamps from the future', () => {
    expect(evaluatePlayIntegrity(good, { ...policy, now: now - 120_000 }).reasons).toContain('token is not fresh');
  });

  it('supports the classic nonce path', () => {
    const p: PlayIntegrityPayload = { ...good, requestDetails: { requestPackageName: 'com.example.app', nonce: 'n1', timestampMillis: now } };
    expect(evaluatePlayIntegrity(p, { packageName: 'com.example.app', expectedNonce: 'n1', now }).ok).toBe(true);
    expect(evaluatePlayIntegrity(p, { packageName: 'com.example.app', expectedNonce: 'n2', now }).ok).toBe(false);
  });

  it('rejects a different signing certificate or app package', () => {
    expect(evaluatePlayIntegrity(good, { ...policy, certificateSha256Digests: ['other'] }).reasons).toContain('signing certificate digest does not match');
    const p = { ...good, appIntegrity: { ...good.appIntegrity, packageName: 'com.evil' } };
    expect(evaluatePlayIntegrity(p, policy).reasons).toContain('appIntegrity.packageName does not match');
  });
});

describe('Play Integrity hardening', () => {
  it('rejects Play Console test responses unless allowed', () => {
    const t: PlayIntegrityPayload = { ...good, testingDetails: { isTestingResponse: true } };
    expect(evaluatePlayIntegrity(t, policy).reasons).toContain('test response (Play Console testing) is not allowed');
    expect(evaluatePlayIntegrity(t, { ...policy, allowTestingResponses: true }).ok).toBe(true);
  });

  it('enforces a minimum versionCode', () => {
    const p: PlayIntegrityPayload = { ...good, appIntegrity: { ...good.appIntegrity, versionCode: '41' } };
    expect(evaluatePlayIntegrity(p, { ...policy, minVersionCode: 42 }).ok).toBe(false);
    expect(evaluatePlayIntegrity(p, { ...policy, minVersionCode: 41 }).ok).toBe(true);
    expect(evaluatePlayIntegrity(good, { ...policy, minVersionCode: 1 }).ok).toBe(false);
  });

  it('maps HTTP failures to stable codes', async () => {
    const decode = (status: number) =>
      decodePlayIntegrityToken('tok', {
        packageName: 'com.example.app',
        getAccessToken: async () => 'at',
        fetchImpl: (async () => new Response('{}', { status })) as unknown as typeof fetch,
      });
    await expect(decode(400)).rejects.toMatchObject({ code: 'TOKEN_INVALID' });
    await expect(decode(403)).rejects.toMatchObject({ code: 'CONFIGURATION_ERROR' });
    await expect(decode(429)).rejects.toMatchObject({ code: 'UPSTREAM_ERROR' });
    await expect(decode(503)).rejects.toMatchObject({ code: 'UPSTREAM_ERROR' });
  });

  it('maps network failures and timeouts to UPSTREAM_ERROR', async () => {
    const fetchImpl = (async (_u: string, init: RequestInit) =>
      new Promise((_r, reject) => init.signal!.addEventListener('abort', () => reject(init.signal!.reason)))) as unknown as typeof fetch;
    await expect(
      decodePlayIntegrityToken('tok', { packageName: 'com.example.app', getAccessToken: async () => 'at', fetchImpl, timeoutMs: 10 }),
    ).rejects.toMatchObject({ code: 'UPSTREAM_ERROR' });
  });
});
