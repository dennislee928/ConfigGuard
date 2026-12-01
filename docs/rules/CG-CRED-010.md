# CG-CRED-010: Provider token or private key exposed

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-CRED-010` (`provider-token-exposed`) |
| Default severity | critical |
| Tags | security, secrets, CWE-798 |

## Description

The value matches the format of a provider-issued credential (cloud key, API token, private key). Such credentials cannot be regenerated locally.

## Remediation

Revoke the credential at the provider, issue a new one, store it in a secret manager, and purge it from history.

## Commands

```sh
configguard explain CG-CRED-010
configguard fix --interactive
```
