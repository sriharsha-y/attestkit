import { randomBytes, randomUUID } from 'node:crypto';
import { AttestKitError } from './errors.js';

export interface IssuedChallenge {
  /** Opaque id the app sends back with its proof. */
  id: string;
  /** Raw challenge bytes. Send to the app as base64url. */
  value: Buffer;
  expiresAt: number;
}

/**
 * Stores single-use challenges. `consume` must atomically return-and-delete,
 * so a challenge can never be used twice. Back it with Redis (GETDEL) or a
 * database row lock in production.
 */
export interface ChallengeStore {
  put(challenge: IssuedChallenge): Promise<void>;
  /** Returns the challenge and deletes it, or undefined if unknown or already used. */
  consume(id: string): Promise<IssuedChallenge | undefined>;
}

/** In-memory store for tests and examples only. Not shared between processes. */
export class InMemoryChallengeStore implements ChallengeStore {
  private readonly items = new Map<string, IssuedChallenge>();

  async put(challenge: IssuedChallenge): Promise<void> {
    this.items.set(challenge.id, challenge);
    this.prune();
  }

  async consume(id: string): Promise<IssuedChallenge | undefined> {
    const c = this.items.get(id);
    this.items.delete(id);
    return c;
  }

  private prune(): void {
    const now = Date.now();
    for (const [id, c] of this.items) if (c.expiresAt < now) this.items.delete(id);
  }
}

export interface ChallengeOptions {
  /** Lifetime in milliseconds. Default 2 minutes. */
  ttlMs?: number;
  /** Size in bytes. Default 32. */
  size?: number;
}

export async function issueChallenge(store: ChallengeStore, opts: ChallengeOptions = {}): Promise<IssuedChallenge> {
  const challenge: IssuedChallenge = {
    id: randomUUID(),
    value: randomBytes(opts.size ?? 32),
    expiresAt: Date.now() + (opts.ttlMs ?? 120_000),
  };
  await store.put(challenge);
  return challenge;
}

/** Consumes a challenge, failing if it is unknown, already used or expired. */
export async function consumeChallenge(store: ChallengeStore, id: string, now = Date.now()): Promise<Buffer> {
  const c = await store.consume(id);
  if (!c) throw new AttestKitError('CHALLENGE_UNKNOWN', 'Challenge is unknown or was already used');
  if (c.expiresAt < now) throw new AttestKitError('CHALLENGE_EXPIRED', 'Challenge has expired');
  return c.value;
}
