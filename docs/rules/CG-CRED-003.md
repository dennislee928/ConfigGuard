# CG-CRED-003: Default credential

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-CRED-003` (`default-credential`) |
| Default severity | high |
| Tags | security, secrets, CWE-1392 |

## Description

The credential matches a well-known default value (e.g. `admin`, `changeme`, `postgres`). Default credentials are the first thing attackers try.

## Remediation

Generate a unique random credential per environment and rotate the deployed value.

## Commands

```sh
configguard explain CG-CRED-003
configguard fix --interactive
```
