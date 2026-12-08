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
  /** Must match the key: true if it was created with allowDeviceCredential (honoured on Android 11+). */
  allowDeviceCredential?: boolean;
}

function onlyOn(os: 'android' | 'ios', name: string): void {
  if (Platform.OS !== os) throw new Error(`AttestKit.${os}.${name} is only available on ${os}`);
}

export const android = {
  /** Warms up Play Integrity. Call once, e.g. at app start. */
  preparePlayIntegrity(cloudProjectNumber: string | number): Promise<void> {
    onlyOn('android', 'preparePlayIntegrity');
    return Native.preparePlayIntegrity(String(cloudProjectNumber));
  },

  /** A Play Integrity token whose requestHash binds `body ‖ challenge`. */
  requestPlayIntegrityToken(body: string, challenge: string): Promise<string> {
    onlyOn('android', 'requestPlayIntegrityToken');
    return Native.requestPlayIntegrityToken(body, challenge);
  },

  /** Creates a hardware key with the challenge in its attestation. Returns the base64 DER chain (leaf first). */
  generateAttestedKey(alias: string, challenge: string, options: AttestedKeyOptions = {}): Promise<string[]> {
    onlyOn('android', 'generateAttestedKey');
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
    onlyOn('android', 'signRequest');
    return Native.signRequest(alias, body, challenge);
  },

  /** Signs `body ‖ challenge` with a user-auth key, showing the system prompt when the key needs it. */
  signRequestWithPrompt(alias: string, body: string, challenge: string, prompt: PromptOptions): Promise<string> {
    onlyOn('android', 'signRequestWithPrompt');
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
    onlyOn('android', 'deleteKey');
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
    onlyOn('ios', 'generateKey');
    return Native.appAttestGenerateKey();
  },

  /** Asks Apple to certify the key for this challenge. Returns the base64 attestation object. */
  attestKey(keyId: string, challenge: string): Promise<string> {
    onlyOn('ios', 'attestKey');
    return Native.appAttestAttestKey(keyId, challenge);
  },

  /** Signs `body ‖ challenge` with the attested key (local, no network). Returns the base64 assertion. */
  generateAssertion(keyId: string, body: string, challenge: string): Promise<string> {
    onlyOn('ios', 'generateAssertion');
    return Native.appAttestGenerateAssertion(keyId, body, challenge);
  },

  /** Optional Face ID / Touch ID (or passcode) protected key. Returns the base64 SPKI public key. */
  createUserAuthKey(tag: string, policy: 'biometryCurrentSet' | 'userPresence' = 'biometryCurrentSet'): Promise<string> {
    onlyOn('ios', 'createUserAuthKey');
    return Native.createUserAuthKey(tag, policy);
  },

  /** Shows the system prompt and signs `body ‖ challenge`. Returns a base64 DER signature. */
  signRequestWithUserAuthKey(tag: string, body: string, challenge: string, reason: string): Promise<string> {
    onlyOn('ios', 'signRequestWithUserAuthKey');
    return Native.signRequestWithUserAuthKey(tag, body, challenge, reason);
  },

  deleteUserAuthKey(tag: string): Promise<void> {
    onlyOn('ios', 'deleteUserAuthKey');
    return Native.deleteUserAuthKey(tag);
  },
};

const AttestKit = { android, ios };
export default AttestKit;
