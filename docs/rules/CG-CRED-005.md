# CG-CRED-005: Credential reused across variables

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-CRED-005` (`reused-credential`) |
| Default severity | medium |
| Tags | security, secrets |

## Description

The same credential value is used for different purposes. Compromise of one consumer exposes the others, and rotation becomes coupled.

## Remediation

Use a distinct secret per purpose; keep a single source of truth and reference it where sharing is intended.

## Commands

```sh
configguard explain CG-CRED-005
configguard fix --interactive
```
