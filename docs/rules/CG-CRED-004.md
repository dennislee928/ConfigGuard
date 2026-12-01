# CG-CRED-004: Unsafe credential fallback

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-CRED-004` (`unsafe-fallback`) |
| Default severity | high |
| Tags | security, secrets, CWE-1188 |

## Description

A credential variable has a literal default (`${VAR:-value}`). When the variable is not set, the service silently starts with the fallback value instead of failing.

## Remediation

Use `${VAR:?VAR must be set}` so deployments fail fast when the secret is missing, and remove the literal default.

## Commands

```sh
configguard explain CG-CRED-004
configguard fix --interactive
```
