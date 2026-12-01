# CG-CRED-006: Credential embedded in connection string

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-CRED-006` (`credential-in-connection-string`) |
| Default severity | high |
| Tags | security, secrets, CWE-798 |

## Description

A connection URL contains a literal password (`scheme://user:password@host`). URLs are frequently logged and displayed.

## Remediation

Build the URL from a secret reference (e.g. `postgres://app:${DB_PASSWORD}@db/app`) or pass the password separately.

## Commands

```sh
configguard explain CG-CRED-006
configguard fix --interactive
```
