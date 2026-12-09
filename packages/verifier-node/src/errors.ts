/**
 * Every verification failure throws an AttestKitError with a stable `code`,
 * so servers can log and branch on the reason without parsing messages.
 */
export type AttestKitErrorCode =
  | 'INVALID_INPUT'
  | 'CHALLENGE_UNKNOWN'
  | 'CHALLENGE_EXPIRED'
  | 'CHAIN_INVALID'
  | 'ROOT_UNTRUSTED'
  | 'CERT_EXPIRED'
  | 'CERT_REVOKED'
  | 'EXTENSION_MISSING'
  | 'CHALLENGE_MISMATCH'
  | 'SECURITY_LEVEL_REJECTED'
  | 'BOOT_STATE_REJECTED'
  | 'BOOTLOADER_UNLOCKED'
  | 'PATCH_LEVEL_TOO_OLD'
  | 'APP_ID_MISMATCH'
  | 'SIGNING_CERT_MISMATCH'
  | 'KEY_ID_MISMATCH'
  | 'NONCE_MISMATCH'
  | 'COUNTER_INVALID'
  | 'ENVIRONMENT_REJECTED'
  | 'SIGNATURE_INVALID'
  /** The upstream service rejected the token itself (bad, foreign or expired): a client problem. */
  | 'TOKEN_INVALID'
  /** The upstream service is unreachable, timed out or failed: retry later. */
  | 'UPSTREAM_ERROR'
  /** Server-side setup problem, such as a missing optional dependency or rejected service credentials. */
  | 'CONFIGURATION_ERROR';

export class AttestKitError extends Error {
  readonly code: AttestKitErrorCode;

  constructor(code: AttestKitErrorCode, message: string) {
    super(message);
    this.name = 'AttestKitError';
    this.code = code;
  }
}
