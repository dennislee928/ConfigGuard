# CG-AUTH-001: Empty credential

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-AUTH-001` (`empty-credential`) |
| Default severity | high |
| Tags | security, authentication, CWE-306 |

## Description

A credential variable is set to an empty value. Depending on the service this disables authentication or falls back to a default.

## Remediation

Set a strong generated credential, or remove the variable if authentication is handled elsewhere.

## Commands

```sh
configguard explain CG-AUTH-001
configguard fix --interactive
```
