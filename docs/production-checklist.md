# Production checklist

The example server shows the flow. Before relying on attestation in production:

## Trust

- [ ] Root certificates are pinned in your deployment, fingerprints checked against Google's and Apple's published values.
- [ ] All current Google attestation roots are trusted (including the 2026 ECDSA P-384 root).
- [ ] A real revocation list is used (`CachedRevocationList`), refreshed regularly; alert if refresh keeps failing.
- [ ] `allowedEnvironments` for App Attest is `['production']` in production.

## Challenges and replay

- [ ] Challenges live in a shared store (Redis / database), are single-use and expire within minutes.
- [ ] Consuming a challenge is atomic (for example Redis `GETDEL`).
- [ ] The App Attest counter is stored with a compare-and-set after each successful assertion (`UPDATE … SET counter = :new WHERE counter = :previous`), so parallel assertions can't both pass.

## Policy

- [ ] Decided which Android security levels, boot states and minimum patch level to accept.
- [ ] Decided what happens when a proof is missing (unsupported device, Google or Apple outage, quota): step up, lower limits, or deny.
- [ ] Contradictions between signals lead to deny.
- [ ] Play Integrity policy reviewed (required labels, licence, signing digest).

## Operations

- [ ] Authentication, rate limiting and request size limits on all endpoints.
- [ ] Logging of verification failures with their `code`, without logging secrets or full tokens.
- [ ] Monitoring and alerts for spikes in failures.
- [ ] Play Integrity quota increase requested for your expected volume; App Attest rollout staged to stay under ~100 `attestKey` calls per second.
- [ ] Secrets (Google service account, DeviceCheck key) come from a secret manager, not the repo.

## Testing

- [ ] Rejected: patched callbacks on a rooted/jailbroken phone, re-signed app, replayed request, edited body, reused or expired challenge, copied attestation, requests from scripts.
- [ ] Tested on low-end devices for key-creation latency.
- [ ] Tested reinstall and restore flows on iOS.
