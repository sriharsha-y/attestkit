import { createHash, timingSafeEqual } from 'node:crypto';
import { AttestKitError } from './errors.js';

/** Bytes-like input accepted by the public API. Strings are treated as base64 / base64url. */
export type BytesInput = Uint8Array | string;

export function toBuffer(input: BytesInput, field: string): Buffer {
  if (typeof input === 'string') {
    if (!/^[A-Za-z0-9+/_-]*={0,2}$/.test(input)) {
      throw new AttestKitError('INVALID_INPUT', `${field} is not valid base64`);
    }
    return Buffer.from(input.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  }
  if (input instanceof Uint8Array) {
    return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new AttestKitError('INVALID_INPUT', `${field} must be bytes or a base64 string`);
}

export function sha256(...parts: Uint8Array[]): Buffer {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
}

/** Constant-time comparison; false for different lengths. */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  return timingSafeEqual(a, b);
}

/**
 * The binding convention shared by every AttestKit SDK:
 * clientData = UTF-8 bytes of the request body, followed by the raw challenge bytes.
 * Hash it with SHA-256 for Play Integrity `requestHash` and App Attest `clientDataHash`.
 */
export function buildClientData(body: string | Uint8Array, challenge: BytesInput): Buffer {
  const bodyBytes = typeof body === 'string' ? Buffer.from(body, 'utf8') : Buffer.from(body);
  return Buffer.concat([bodyBytes, toBuffer(challenge, 'challenge')]);
}

export function hex(b: Uint8Array): string {
  return Buffer.from(b).toString('hex');
}
