/*
 * EXAMPLE ONLY - not production code.
 * Shows how to wire @attestkit/verifier into HTTP endpoints for the example apps.
 * Before using any of this in production, read docs/production-checklist.md:
 * replace the in-memory stores, add authentication, rate limiting, logging and monitoring.
 *
 * IMPORTANT: `userId` is taken from the request body only to keep the example small. In a real
 * service it must come from the authenticated session, or anyone could act as any user.
 */
import Fastify, { FastifyInstance } from 'fastify';
import {
  AttestKitError,
  ChallengeStore,
  InMemoryChallengeStore,
  RevocationList,
  buildClientData,
  consumeChallenge,
  decodePlayIntegrityToken,
  evaluatePlayIntegrity,
  issueChallenge,
  sha256,
  verifyAndroidKeyAttestation,
  verifyAppAttestAssertion,
  verifyAppAttestAttestation,
  verifyDeviceSignature,
} from '@attestkit/verifier';

export interface AppConfig {
  devMode: boolean;
  /** Fastify request logging, which also records why verifications were rejected. Default false (tests). */
  logger?: boolean;
  android?: {
    packageName: string;
    signingCertDigests: string[];
    trustedRoots: string[];
    getRevocationList: () => Promise<RevocationList>;
    /** Present only when Google credentials are configured. */
    getAccessToken?: () => Promise<string>;
  };
  ios?: {
    teamId: string;
    bundleId: string;
    appleRoot: string;
  };
  challengeStore?: ChallengeStore;
}

interface AndroidDevice { publicKeyPem: string }
interface IosDevice { publicKeyPem: string; counter: number; development: boolean }

export function buildApp(config: AppConfig): FastifyInstance {
  const app = Fastify({ logger: config.logger ?? false, bodyLimit: 64 * 1024 });
  const challenges = config.challengeStore ?? new InMemoryChallengeStore();
  // In-memory "database" keyed by userId. Use a real database in production.
  const androidDevices = new Map<string, AndroidDevice>();
  const iosDevices = new Map<string, IosDevice>();
  // Public key -> userId, so one device key can't be bound to two users (Apple's guidance).
  const keyOwners = new Map<string, string>();

  /** Refuses to replace an existing registration or to reuse a key bound to someone else. */
  function bindKey(userId: string, publicKeyPem: string, existing: unknown): void {
    const owner = keyOwners.get(publicKeyPem);
    if (existing || (owner && owner !== userId)) {
      throw Object.assign(new Error('Device already registered; re-registration needs step-up authentication'), { statusCode: 409 });
    }
    keyOwners.set(publicKeyPem, userId);
  }

  if (config.devMode) {
    console.warn('WARNING: DEV_MODE is on. App Attest development attestations are accepted. Never use this in production.');
  }

  app.setErrorHandler((err, req, reply) => {
    if (err instanceof AttestKitError) {
      // Log the detail; return only the code, so attackers don't learn which check failed and why.
      req.log.warn({ code: err.code, reason: err.message }, 'Verification rejected');
      const status = err.code === 'UPSTREAM_ERROR' ? 502 : err.code === 'CONFIGURATION_ERROR' ? 500 : 401;
      return reply.status(status).send({ ok: false, code: err.code });
    }
    const status = (err as { statusCode?: number }).statusCode;
    if (status === 409) return reply.status(409).send({ ok: false, code: 'ALREADY_REGISTERED', message: (err as Error).message });
    if (status && status < 500) return reply.status(status).send({ ok: false, code: 'BAD_REQUEST', message: (err as Error).message });
    console.error(err);
    return reply.status(500).send({ ok: false, code: 'INTERNAL' });
  });

  const str = { type: 'string', minLength: 1, maxLength: 16384 } as const;

  app.post('/v1/challenge', async () => {
    const c = await issueChallenge(challenges);
    return { challengeId: c.id, challenge: c.value.toString('base64url'), expiresAt: c.expiresAt };
  });

  // ---------------- Android ----------------

  app.post<{ Body: { userId: string; challengeId: string; certificateChain: string[] } }>(
    '/v1/android/register',
    { schema: { body: { type: 'object', required: ['userId', 'challengeId', 'certificateChain'], properties: { userId: str, challengeId: str, certificateChain: { type: 'array', minItems: 2, maxItems: 10, items: str } } } } },
    async (req, reply) => {
      const a = config.android;
      if (!a) return reply.status(501).send({ ok: false, code: 'NOT_CONFIGURED' });
      const challenge = await consumeChallenge(challenges, req.body.challengeId);
      const result = verifyAndroidKeyAttestation({
        certificateChain: req.body.certificateChain,
        challenge,
        trustedRoots: a.trustedRoots,
        packageName: a.packageName,
        signingCertDigests: a.signingCertDigests,
        revocationList: await a.getRevocationList(),
      });
      bindKey(req.body.userId, result.publicKeyPem, androidDevices.get(req.body.userId));
      androidDevices.set(req.body.userId, { publicKeyPem: result.publicKeyPem });
      const { publicKeyPem: _omit, ...summary } = result;
      return { ok: true, device: summary };
    },
  );

  app.post<{ Body: { userId: string; challengeId: string; body: string; signature: string } }>(
    '/v1/android/verify',
    { schema: { body: { type: 'object', required: ['userId', 'challengeId', 'body', 'signature'], properties: { userId: str, challengeId: str, body: { type: 'string', maxLength: 16384 }, signature: str } } } },
    async (req, reply) => {
      const device = androidDevices.get(req.body.userId);
      if (!device) return reply.status(404).send({ ok: false, code: 'DEVICE_NOT_REGISTERED' });
      const challenge = await consumeChallenge(challenges, req.body.challengeId);
      verifyDeviceSignature({ publicKeyPem: device.publicKeyPem, data: buildClientData(req.body.body, challenge), signature: req.body.signature });
      return { ok: true };
    },
  );

  app.post<{ Body: { challengeId: string; body: string; token: string } }>(
    '/v1/android/play-integrity',
    { schema: { body: { type: 'object', required: ['challengeId', 'body', 'token'], properties: { challengeId: str, body: { type: 'string', maxLength: 16384 }, token: str } } } },
    async (req, reply) => {
      const a = config.android;
      if (!a?.getAccessToken) return reply.status(501).send({ ok: false, code: 'NOT_CONFIGURED', message: 'Set GOOGLE_APPLICATION_CREDENTIALS' });
      const challenge = await consumeChallenge(challenges, req.body.challengeId);
      const expectedRequestHash = sha256(buildClientData(req.body.body, challenge)).toString('base64url');
      const payload = await decodePlayIntegrityToken(req.body.token, { packageName: a.packageName, getAccessToken: a.getAccessToken });
      const decision = evaluatePlayIntegrity(payload, { packageName: a.packageName, expectedRequestHash });
      if (!decision.ok) req.log.warn({ reasons: decision.reasons }, 'Play Integrity rejected');
      // Don't return the verdict itself: it would help attackers tune their setup.
      return reply.status(decision.ok ? 200 : 401).send({ ok: decision.ok });
    },
  );

  // ---------------- iOS ----------------

  app.post<{ Body: { userId: string; challengeId: string; keyId: string; attestation: string } }>(
    '/v1/ios/register',
    { schema: { body: { type: 'object', required: ['userId', 'challengeId', 'keyId', 'attestation'], properties: { userId: str, challengeId: str, keyId: str, attestation: { type: 'string', minLength: 1, maxLength: 65536 } } } } },
    async (req, reply) => {
      const i = config.ios;
      if (!i) return reply.status(501).send({ ok: false, code: 'NOT_CONFIGURED' });
      const challenge = await consumeChallenge(challenges, req.body.challengeId);
      const result = verifyAppAttestAttestation({
        attestation: req.body.attestation,
        keyId: req.body.keyId,
        challenge,
        teamId: i.teamId,
        bundleId: i.bundleId,
        appleRoot: i.appleRoot,
        allowedEnvironments: config.devMode ? ['production', 'development'] : ['production'],
      });
      bindKey(req.body.userId, result.publicKeyPem, iosDevices.get(req.body.userId));
      iosDevices.set(req.body.userId, { publicKeyPem: result.publicKeyPem, counter: 0, development: result.environment === 'development' });
      return { ok: true, environment: result.environment };
    },
  );

  app.post<{ Body: { userId: string; challengeId: string; body: string; assertion: string } }>(
    '/v1/ios/verify',
    { schema: { body: { type: 'object', required: ['userId', 'challengeId', 'body', 'assertion'], properties: { userId: str, challengeId: str, body: { type: 'string', maxLength: 16384 }, assertion: str } } } },
    async (req, reply) => {
      const i = config.ios;
      if (!i) return reply.status(501).send({ ok: false, code: 'NOT_CONFIGURED' });
      const device = iosDevices.get(req.body.userId);
      if (!device) return reply.status(404).send({ ok: false, code: 'DEVICE_NOT_REGISTERED' });
      const challenge = await consumeChallenge(challenges, req.body.challengeId);
      const { counter } = verifyAppAttestAssertion({
        assertion: req.body.assertion,
        clientData: buildClientData(req.body.body, challenge),
        publicKeyPem: device.publicKeyPem,
        previousCounter: device.counter,
        teamId: i.teamId,
        bundleId: i.bundleId,
        environment: device.development ? 'development' : 'production',
      });
      device.counter = counter; // production: compare-and-set (UPDATE … WHERE counter = previous)
      return { ok: true };
    },
  );

  return app;
}
