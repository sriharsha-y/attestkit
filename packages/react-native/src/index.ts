import { Platform } from 'react-native';
import Native from './NativeAttestKit';

/**
 * AttestKit for React Native.
 *
 * Every proof is bound to `body ‖ challenge`, where `challenge` is the base64url string your
 * server issued and `body` is the exact request body string you send. The server rebuilds the
 * same bytes with `buildClientData(body, challenge)` from @attestkit/verifier.
 */

export interface UserAuthenticationOptions {
  /** 0 = every signature needs a fresh prompt (default); N = any authentication in the last N seconds. */
  timeoutSeconds?: number;
  /** Also accept the device PIN / pattern / password. */
  allowDeviceCredential?: boolean;
}

export interface AttestedKeyOptions {
  /** Default true. Falls back to the TEE when the device has no StrongBox. */
  preferStrongBox?: boolean;
  /** Optional. Omit for a key that signs silently. */
  userAuthentication?: UserAuthenticationOptions;
}

export interface PromptOptions {
  title: string;
  subtitle?: string;
  /** Shown when only biometrics are allowed. */
  cancelText?: string;
  /** Must match the key: true if it was created with allowDeviceCredential (every-use keys: Android 11+; time-window keys: every version). */
  allowDeviceCredential?: boolean;
}

/** Rejects with code "UNSUPPORTED_PLATFORM" when called on the wrong platform, like the native module does. */
function wrongPlatform(os: 'android' | 'ios', name: string): Promise<never> | undefined {
  if (Platform.OS === os) return undefined;
  return Promise.reject(Object.assign(new Error(`AttestKit.${os}.${name} is only available on ${os}`), { code: 'UNSUPPORTED_PLATFORM' }));
}

export const android = {
  /** Warms up Play Integrity. Call once, e.g. at app start. */
  preparePlayIntegrity(cloudProjectNumber: string | number): Promise<void> {
    const unsupported = wrongPlatform('android', 'preparePlayIntegrity');
    if (unsupported) return unsupported;
    return Native.preparePlayIntegrity(String(cloudProjectNumber));
  },

  /** A Play Integrity token whose requestHash binds `body ‖ challenge`. */
  requestPlayIntegrityToken(body: string, challenge: string): Promise<string> {
    const unsupported = wrongPlatform('android', 'requestPlayIntegrityToken');
    if (unsupported) return unsupported;
    return Native.requestPlayIntegrityToken(body, challenge);
  },

  /** Creates a hardware key with the challenge in its attestation. Returns the base64 DER chain (leaf first). */
  generateAttestedKey(alias: string, challenge: string, options: AttestedKeyOptions = {}): Promise<string[]> {
    const unsupported = wrongPlatform('android', 'generateAttestedKey');
    if (unsupported) return unsupported;
    const auth = options.userAuthentication;
    return Native.generateAttestedKey(
      alias,
      challenge,
      options.preferStrongBox ?? true,
      auth ? (auth.timeoutSeconds ?? 0) : -1,
      auth?.allowDeviceCredential ?? false,
    );
  },

  /** Signs `body ‖ challenge` with a key that has no per-use user-auth rule. Returns a base64 DER signature. */
  signRequest(alias: string, body: string, challenge: string): Promise<string> {
    const unsupported = wrongPlatform('android', 'signRequest');
    if (unsupported) return unsupported;
    return Native.signRequest(alias, body, challenge);
  },

  /** Signs `body ‖ challenge` with a user-auth key, showing the system prompt when the key needs it. */
  signRequestWithPrompt(alias: string, body: string, challenge: string, prompt: PromptOptions): Promise<string> {
    const unsupported = wrongPlatform('android', 'signRequestWithPrompt');
    if (unsupported) return unsupported;
    return Native.signRequestWithPrompt(
      alias,
      body,
      challenge,
      prompt.title,
      prompt.subtitle ?? '',
      prompt.cancelText ?? 'Cancel',
      prompt.allowDeviceCredential ?? false,
    );
  },

  deleteKey(alias: string): Promise<void> {
    const unsupported = wrongPlatform('android', 'deleteKey');
    if (unsupported) return unsupported;
    return Native.deleteKey(alias);
  },
};

export const ios = {
  /** False on the Simulator, unsupported devices and most app extensions. */
  isAppAttestSupported(): Promise<boolean> {
    if (Platform.OS !== 'ios') return Promise.resolve(false);
    return Native.isAppAttestSupported();
  },

  /** Creates an App Attest key. Persist the returned key ID. */
  generateKey(): Promise<string> {
    const unsupported = wrongPlatform('ios', 'generateKey');
    if (unsupported) return unsupported;
    return Native.appAttestGenerateKey();
  },

  /** Asks Apple to certify the key for this challenge. Returns the base64 attestation object. */
  attestKey(keyId: string, challenge: string): Promise<string> {
    const unsupported = wrongPlatform('ios', 'attestKey');
    if (unsupported) return unsupported;
    return Native.appAttestAttestKey(keyId, challenge);
  },

  /** Signs `body ‖ challenge` with the attested key (local, no network). Returns the base64 assertion. */
  generateAssertion(keyId: string, body: string, challenge: string): Promise<string> {
    const unsupported = wrongPlatform('ios', 'generateAssertion');
    if (unsupported) return unsupported;
    return Native.appAttestGenerateAssertion(keyId, body, challenge);
  },

  /** Optional Face ID / Touch ID (or passcode) protected key. Returns the base64 SPKI public key. */
  createUserAuthKey(tag: string, policy: 'biometryCurrentSet' | 'userPresence' = 'biometryCurrentSet'): Promise<string> {
    const unsupported = wrongPlatform('ios', 'createUserAuthKey');
    if (unsupported) return unsupported;
    return Native.createUserAuthKey(tag, policy);
  },

  /** Shows the system prompt and signs `body ‖ challenge`. Returns a base64 DER signature. */
  signRequestWithUserAuthKey(tag: string, body: string, challenge: string, reason: string): Promise<string> {
    const unsupported = wrongPlatform('ios', 'signRequestWithUserAuthKey');
    if (unsupported) return unsupported;
    return Native.signRequestWithUserAuthKey(tag, body, challenge, reason);
  },

  deleteUserAuthKey(tag: string): Promise<void> {
    const unsupported = wrongPlatform('ios', 'deleteUserAuthKey');
    if (unsupported) return unsupported;
    return Native.deleteUserAuthKey(tag);
  },
};

const AttestKit = { android, ios };
export default AttestKit;
