# CG-IMG-002: Secret not consumed by the service image

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-IMG-002` (`secret-not-consumed-by-image`) |
| Default severity | medium |
| Tags | security, secrets, containers |

## Description

The service sets a credential variable that the image's entrypoint never reads. The service may silently run with a different (possibly default) credential.

## Remediation

Use the variable names the image actually reads (see `configguard image contract`), or remove the unused secret.

## Commands

```sh
configguard explain CG-IMG-002
configguard fix --interactive
```
