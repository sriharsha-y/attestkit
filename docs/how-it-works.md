# How attestation works

Your server can't see the phone. Attestation lets something you trust vouch for the **app** and the **device**, using a key the attacker can't copy. Every mechanism answers some of three questions:

1. **Is this my real app?** Not a modified copy, not a script.
2. **Is the device trustworthy?** Not rooted or jailbroken, not an emulator.
3. **Is this request fresh and unchanged?** Not replayed, not edited.

## The three mechanisms

### Android: Play Integrity (Google vouches)

Google Play builds a signed, encrypted **verdict** about the app and device. The app can't read or change it; your server asks Google to decode it and then applies its own policy. Decided outside your app, so beating in-app code doesn't change it. Needs Google Play services; has a daily quota (10,000 by default).

### Android: Key Attestation (the chip vouches)

The app creates a key inside the TEE or StrongBox. The chip returns a **certificate chain** up to Google's root that states where the key lives, the boot state, the patch level and the app's package and signing certificate. Your server checks the chain **offline**, saves the public key, and verifies a signature on later requests. No quota, no live Google call (only the revocation list, cached).

### iOS: App Attest (Apple + Secure Enclave vouch)

The app creates a Secure Enclave key. Apple certifies it once (`attestKey`). After that, the key signs requests (**assertions**) locally. Your server checks everything offline against Apple's App Attestation root. It proves a genuine app on genuine Apple hardware; it does **not** report jailbreak or boot state.

## Certificate chains

Key attestation and App Attest send an X.509 chain, like TLS: each certificate is signed by the one above it, up to a root. Two differences: you pin Google's or Apple's attestation root yourself (it isn't in the OS trust store), and the bottom certificate describes a key just made inside a phone's secure chip plus facts about it, not a website.

## Binding

AttestKit binds every proof to a specific request the same way on every platform:

```
clientData = UTF-8(body) || challengeBytes
```

| Proof | What is bound |
|---|---|
| Android key attestation (registration) | raw `challenge` passed to `setAttestationChallenge` |
| Android signature (per request) | SHA256withECDSA over `clientData` |
| Play Integrity (standard) | `requestHash = base64url(SHA-256(clientData))`, no padding |
| App Attest attestation (registration) | `clientDataHash = SHA-256(challenge)` |
| App Attest assertion (per request) | `clientDataHash = SHA-256(clientData)` |

The **challenge** is 32 random bytes from your server, sent as base64url, single-use and short-lived. The server deletes it once used, so a captured request can't be replayed. Binary values the SDKs return (chains, signatures, attestations, assertions) are standard base64.

## Optional: user authentication before signing

Both platforms can make signing require a fingerprint, Face ID or PIN. It's optional and off by default.

- **Android:** a key-creation rule enforced by the chip. It appears in the attestation certificate, so your server can check it.
- **iOS:** App Attest keys can't carry such a rule, so AttestKit offers a separate Secure Enclave key with an access-control rule. Apple doesn't attest it; you vouch for it by sending its public key inside an App Attest assertion at registration. The server can't see the rule itself.

## What attestation doesn't do

It doesn't see what runs inside your app process (hooks, debuggers, overlays). Pair it with runtime protection (RASP) and server-side fraud checks.
