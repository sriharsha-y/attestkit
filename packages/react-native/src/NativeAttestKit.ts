import type { TurboModule } from 'react-native';
import { TurboModuleRegistry } from 'react-native';

/**
 * TurboModule spec. Binary values cross the bridge as base64 strings; challenges are the
 * base64url strings your server issued. Platform-specific methods reject with
 * code "UNSUPPORTED_PLATFORM" on the other platform.
 */
export interface Spec extends TurboModule {
  // ---- Android: Play Integrity ----
  preparePlayIntegrity(cloudProjectNumber: string): Promise<void>;
  requestPlayIntegrityToken(body: string, challenge: string): Promise<string>;

  // ---- Android: key attestation ----
  /** userAuthTimeoutSeconds: -1 = no user-auth rule, 0 = every use, N = time window. Returns base64 DER chain, leaf first. */
  generateAttestedKey(
    alias: string,
    challenge: string,
    preferStrongBox: boolean,
    userAuthTimeoutSeconds: number,
    allowDeviceCredential: boolean,
  ): Promise<string[]>;
  signRequest(alias: string, body: string, challenge: string): Promise<string>;
  signRequestWithPrompt(
    alias: string,
    body: string,
    challenge: string,
    title: string,
    subtitle: string,
    cancelText: string,
    allowDeviceCredential: boolean,
  ): Promise<string>;
  deleteKey(alias: string): Promise<void>;

  // ---- iOS: App Attest ----
  isAppAttestSupported(): Promise<boolean>;
  appAttestGenerateKey(): Promise<string>;
  /** Returns the base64 attestation object. */
  appAttestAttestKey(keyId: string, challenge: string): Promise<string>;
  /** Returns the base64 assertion over body ‖ challenge. */
  appAttestGenerateAssertion(keyId: string, body: string, challenge: string): Promise<string>;

  // ---- iOS: optional user-auth key ----
  /** policy: "biometryCurrentSet" | "userPresence". Returns the base64 SPKI public key. */
  createUserAuthKey(tag: string, policy: string): Promise<string>;
  signRequestWithUserAuthKey(tag: string, body: string, challenge: string, reason: string): Promise<string>;
  deleteUserAuthKey(tag: string): Promise<void>;
}

export default TurboModuleRegistry.getEnforcing<Spec>('AttestKit');
