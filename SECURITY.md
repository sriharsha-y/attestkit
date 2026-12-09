# Security policy

AttestKit is security software. Please report vulnerabilities **privately**.

## Reporting

Use GitHub's **private vulnerability reporting**: open the repository's **Security** tab and choose **Report a vulnerability**. Please do not open public issues for security problems.

Include:

- the affected package and version,
- a description and impact,
- steps or a proof of concept to reproduce,
- any suggested fix.

We aim to acknowledge reports within 5 working days and to agree a disclosure timeline with you.

## Scope

In scope: the SDKs under `packages/` and the verifier libraries. Examples under `examples/` are not production code, but report issues there too if they could mislead integrators.

Out of scope: weaknesses in Google Play Integrity, Android Keystore or Apple App Attest themselves (report those to Google or Apple).

## Supported versions

Only the latest release receives security fixes during the 0.x series.
