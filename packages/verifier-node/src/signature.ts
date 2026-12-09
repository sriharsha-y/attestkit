import { createPublicKey, verify } from 'node:crypto';
import { AttestKitError } from './errors.js';
import { BytesInput, toBuffer } from './encoding.js';

export interface SignatureOptions {
  /** Public key saved at registration (SPKI PEM), from verifyAndroidKeyAttestation or a vouched iOS user-auth key. */
  publicKeyPem: string;
  /** The exact bytes the app signed, normally buildClientData(body, challenge). */
  data: Uint8Array;
  /** DER-encoded ECDSA signature (SHA256withECDSA on Android, CryptoKit derRepresentation on iOS). */
  signature: BytesInput;
}

/** Verifies an ECDSA P-256 / SHA-256 signature made with a device-bound key. Throws on failure. */
export function verifyDeviceSignature(opts: SignatureOptions): void {
  let key;
  try {
    key = createPublicKey(opts.publicKeyPem);
  } catch {
    throw new AttestKitError('INVALID_INPUT', 'publicKeyPem is not a valid public key');
  }
  // Device keys are always EC P-256; refuse anything else (for example an RSA or secp256k1 key
  // that a tampered app slipped into a registration) rather than verifying with it.
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw new AttestKitError('INVALID_INPUT', 'publicKeyPem is not an EC P-256 key');
  }
  let ok = false;
  try {
    ok = verify('sha256', opts.data, key, toBuffer(opts.signature, 'signature'));
  } catch {
    ok = false;
  }
  if (!ok) throw new AttestKitError('SIGNATURE_INVALID', 'Signature does not verify with the registered key');
}
