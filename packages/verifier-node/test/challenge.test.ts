import { describe, it, expect } from 'vitest';
import { InMemoryChallengeStore, issueChallenge, consumeChallenge, AttestKitError } from '../src/index.js';

describe('challenges', () => {
  it('can be used exactly once', async () => {
    const store = new InMemoryChallengeStore();
    const c = await issueChallenge(store);
    expect(c.value.length).toBe(32);
    expect(await consumeChallenge(store, c.id)).toEqual(c.value);
    await expect(consumeChallenge(store, c.id)).rejects.toMatchObject({ code: 'CHALLENGE_UNKNOWN' });
  });

  it('expire', async () => {
    const store = new InMemoryChallengeStore();
    const c = await issueChallenge(store, { ttlMs: 1000 });
    await expect(consumeChallenge(store, c.id, Date.now() + 5000)).rejects.toBeInstanceOf(AttestKitError);
  });
});
