# CG-IMG-001: Image default credential in effect

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-IMG-001` (`image-default-credential-in-effect`) |
| Default severity | high |
| Tags | security, secrets, containers, CWE-1392 |

## Description

The service image ships a default value (image ENV or entrypoint fallback) for a credential the service does not override, so every deployment of this image shares the same credential.

## Remediation

Set the credential explicitly for this service from a secret (prefer the image's `*_FILE` variant with Compose secrets when supported).

## Commands

```sh
configguard explain CG-IMG-001
configguard fix --interactive
```
