import { X509Certificate } from 'node:crypto';
import { AsnConvert } from '@peculiar/asn1-schema';
import { Certificate } from '@peculiar/asn1-x509';
import { AttestKitError } from './errors.js';
import { bytesEqual } from './encoding.js';

export function parseCert(der: Buffer, field: string): X509Certificate {
  try {
    return new X509Certificate(der);
  } catch {
    throw new AttestKitError('INVALID_INPUT', `${field} is not a valid X.509 certificate`);
  }
}

export function parseRoots(roots: (string | Uint8Array)[]): X509Certificate[] {
  if (!roots.length) throw new AttestKitError('INVALID_INPUT', 'At least one trusted root is required');
  return roots.map((r, i) => {
    try {
      return new X509Certificate(typeof r === 'string' ? r : Buffer.from(r));
    } catch {
      throw new AttestKitError('INVALID_INPUT', `Trusted root #${i} is not a valid certificate`);
    }
  });
}

function spki(cert: X509Certificate): Buffer {
  return cert.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
}

/**
 * Verifies an ordered chain (leaf first, root last): the last certificate's public key
 * matches a trusted root and is self-signed, each certificate is signed by the next, and
 * (unless `checkValidity` is false) every certificate is within its validity period.
 */
export function verifyChain(
  chain: X509Certificate[],
  trustedRoots: X509Certificate[],
  opts: { now: Date; checkValidity: boolean },
): void {
  if (chain.length < 2) throw new AttestKitError('CHAIN_INVALID', 'Certificate chain is too short');

  // Cheapest and most decisive check first: is this our root at all?
  const rootKey = spki(chain[chain.length - 1]!);
  if (!trustedRoots.some((r) => bytesEqual(spki(r), rootKey))) {
    throw new AttestKitError('ROOT_UNTRUSTED', 'Chain does not end in a trusted root');
  }

  for (let i = 0; i < chain.length; i++) {
    const cert = chain[i]!;
    const issuer = chain[i + 1] ?? cert; // last one must be self-signed
    if (!cert.verify(issuer.publicKey)) {
      throw new AttestKitError('CHAIN_INVALID', `Certificate #${i} is not signed by certificate #${i + 1 === chain.length ? i : i + 1}`);
    }
    if (opts.checkValidity) {
      const notBefore = new Date(cert.validFrom);
      const notAfter = new Date(cert.validTo);
      if (opts.now < notBefore || opts.now > notAfter) {
        throw new AttestKitError('CERT_EXPIRED', `Certificate #${i} is outside its validity period`);
      }
    }
  }
}

/** Returns the raw value (contents of the extnValue OCTET STRING) of an extension, or undefined. */
export function getExtension(der: Buffer, oid: string): ArrayBuffer | undefined {
  let cert: Certificate;
  try {
    cert = AsnConvert.parse(new Uint8Array(der), Certificate);
  } catch {
    throw new AttestKitError('INVALID_INPUT', 'Certificate could not be parsed');
  }
  const ext = cert.tbsCertificate.extensions?.find((e) => e.extnID === oid);
  return ext ? ext.extnValue.buffer : undefined;
}

/** Normalised lowercase hex serial without leading zeros, as used by Google's revocation list. */
export function normalisedSerial(cert: X509Certificate): string {
  return cert.serialNumber.toLowerCase().replace(/^0+(?=.)/, '');
}
