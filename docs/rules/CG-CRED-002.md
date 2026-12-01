# CG-CRED-002: Weak credential

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-CRED-002` (`weak-credential`) |
| Default severity | high |
| Tags | security, secrets, CWE-521 |

## Description

The credential is short, low-entropy, predictable or a common password and can be guessed quickly.

## Remediation

Replace it with a randomly generated value of at least 24 characters (`configguard fix`), and rotate it wherever it is already deployed.

## Commands

```sh
configguard explain CG-CRED-002
configguard fix --interactive
```
