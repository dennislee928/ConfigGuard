# CG-CRED-007: Secret defined but not used

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-CRED-007` (`ineffective-secret`) |
| Default severity | low |
| Tags | security, secrets |

## Description

A secret is defined but no analyzed consumer uses it. Either configuration is wrong (the service runs with another, possibly default, credential) or the secret is stale.

## Remediation

Verify the intended consumer reads this variable (see `configguard image analyze`); remove stale secrets.

## Commands

```sh
configguard explain CG-CRED-007
configguard fix --interactive
```
