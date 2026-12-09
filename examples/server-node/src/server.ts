/*
 * EXAMPLE ONLY - not production code. See docs/production-checklist.md.
 * Configuration comes from environment variables; see .env.example.
 */
import { readFileSync } from 'node:fs';
import { CachedRevocationList, googleAccessTokenProvider } from '@attestkit/verifier';
import { AppConfig, buildApp } from './app.js';

const env = process.env;
const config: AppConfig = { devMode: env.DEV_MODE === 'true', logger: true };

if (env.ANDROID_PACKAGE_NAME && env.ANDROID_SIGNING_CERT_SHA256 && env.GOOGLE_ROOTS_FILE) {
  const revocation = new CachedRevocationList({ onRefreshError: (e) => console.warn('Revocation list refresh failed, using cached copy', e) });
  config.android = {
    packageName: env.ANDROID_PACKAGE_NAME,
    signingCertDigests: env.ANDROID_SIGNING_CERT_SHA256.split(','),
    trustedRoots: JSON.parse(readFileSync(env.GOOGLE_ROOTS_FILE, 'utf8')) as string[],
    getRevocationList: () => revocation.get(),
    getAccessToken: env.GOOGLE_APPLICATION_CREDENTIALS ? await googleAccessTokenProvider() : undefined,
  };
} else {
  console.warn('Android not configured (set ANDROID_PACKAGE_NAME, ANDROID_SIGNING_CERT_SHA256, GOOGLE_ROOTS_FILE).');
}

if (env.IOS_TEAM_ID && env.IOS_BUNDLE_ID && env.APPLE_ROOT_FILE) {
  config.ios = { teamId: env.IOS_TEAM_ID, bundleId: env.IOS_BUNDLE_ID, appleRoot: readFileSync(env.APPLE_ROOT_FILE, 'utf8') };
} else {
  console.warn('iOS not configured (set IOS_TEAM_ID, IOS_BUNDLE_ID, APPLE_ROOT_FILE).');
}

const app = buildApp(config);
const port = Number(env.PORT ?? 8080);
await app.listen({ port, host: '0.0.0.0' });
console.log(`AttestKit example server listening on :${port} (EXAMPLE ONLY)`);
