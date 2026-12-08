# AttestKit example server (Node.js)

> **EXAMPLE ONLY.** This server exists so you can try the example apps in a lower environment.
> It keeps everything in memory and has no authentication, rate limiting or monitoring.
> Read the [production checklist](../../docs/production-checklist.md) before building your own.

## Run it

```bash
# from the repo root
npm install
npm run build --workspace @attestkit/verifier
cd packages/verifier-node && npm run fetch-roots   # then compare the printed fingerprints with Google's and Apple's docs
cd ../../examples/server-node
cp .env.example .env   # fill in your package name, signing digest, Team ID, bundle ID
npm start
```

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/challenge` | Single-use challenge (32 bytes, base64url, 2-minute expiry). |
| POST | `/v1/android/register` | Verifies a key attestation chain and stores the device's public key. |
| POST | `/v1/android/verify` | Verifies a signature over `body ‖ challenge` with the stored key. |
| POST | `/v1/android/play-integrity` | Decodes a Play Integrity token with Google and applies a default policy. Needs `GOOGLE_APPLICATION_CREDENTIALS`. |
| POST | `/v1/ios/register` | Verifies an App Attest attestation and stores the public key. |
| POST | `/v1/ios/verify` | Verifies an App Attest assertion over `body ‖ challenge` and the counter. |

Every proof uses a fresh challenge from `/v1/challenge`. All binary values are base64 or base64url.

`DEV_MODE=true` accepts App Attest **development** attestations (debug builds from Xcode). Keep it off anywhere real users are.
