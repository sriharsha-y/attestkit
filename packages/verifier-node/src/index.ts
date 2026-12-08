export { AttestKitError, type AttestKitErrorCode } from './errors.js';
export { buildClientData, sha256, toBuffer, type BytesInput } from './encoding.js';
export {
  InMemoryChallengeStore,
  issueChallenge,
  consumeChallenge,
  type ChallengeStore,
  type IssuedChallenge,
  type ChallengeOptions,
} from './challenge.js';
export { verifyDeviceSignature, type SignatureOptions } from './signature.js';
export {
  verifyAndroidKeyAttestation,
  type AndroidKeyAttestationOptions,
  type AndroidKeyAttestationResult,
  type AndroidSecurityLevel,
  type AndroidBootState,
  type AndroidUserAuth,
} from './android/keyAttestation.js';
export {
  CachedRevocationList,
  revocationListFromJson,
  GOOGLE_ATTESTATION_STATUS_URL,
  type RevocationList,
  type RevocationEntry,
  type CachedRevocationOptions,
} from './android/revocation.js';
export {
  decodePlayIntegrityToken,
  evaluatePlayIntegrity,
  googleAccessTokenProvider,
  type PlayIntegrityPayload,
  type PlayIntegrityPolicy,
  type PlayIntegrityDecision,
  type DeviceLabel,
} from './android/playIntegrity.js';
export {
  verifyAppAttestAttestation,
  verifyAppAttestAssertion,
  type AppAttestAttestationOptions,
  type AppAttestAttestationResult,
  type AppAttestAssertionOptions,
  type AppAttestEnvironment,
  type AppAttestExtensions,
  type ValidationCategoryPolicy,
} from './apple/appAttest.js';
export {
  refreshFraudMetricReceipt,
  APP_ATTEST_DATA_PRODUCTION,
  APP_ATTEST_DATA_DEVELOPMENT,
  type FraudMetricResult,
} from './apple/fraudMetric.js';
export {
  fetchGoogleAttestationRoots,
  certificateFingerprint,
  GOOGLE_ATTESTATION_ROOTS_URL,
  APPLE_APP_ATTEST_ROOT_URL,
} from './roots.js';
