# CG-EXPO-002: Secret passed as a command-line argument

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-EXPO-002` (`secret-in-process-arguments`) |
| Default severity | high |
| Tags | security, secrets, CWE-214 |

## Description

A secret is passed on the command line (e.g. `--requirepass value`). Process arguments are visible to other processes and in `docker inspect`.

## Remediation

Pass the secret via a file (`*_FILE`), Compose secrets or an environment variable reference instead of an argument.

## Commands

```sh
configguard explain CG-EXPO-002
configguard fix --interactive
```
