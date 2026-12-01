# CG-CRED-001: Hardcoded credential

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-CRED-001` (`hardcoded-credential`) |
| Default severity | high |
| Tags | security, secrets, CWE-798 |

## Description

A credential is written as a literal value in a configuration file that is (or may be) committed to version control. Anyone with read access to the repository or its history can use it.

## Remediation

Move the value to a secret store (Compose secrets, an untracked .env, or the CI secret store), reference it by name, and rotate the exposed value.

## Commands

```sh
configguard explain CG-CRED-001
configguard fix --interactive
```
