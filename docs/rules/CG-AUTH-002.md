# CG-AUTH-002: Authentication disabled or anonymous access allowed

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-AUTH-002` (`authentication-disabled`) |
| Default severity | high |
| Tags | security, authentication, CWE-306 |

## Description

Configuration explicitly allows empty passwords, anonymous access, trust authentication or disables authentication.

## Remediation

Enable authentication with a generated credential. If unauthenticated access is intended, restrict network exposure to a private network.

## Commands

```sh
configguard explain CG-AUTH-002
configguard fix --interactive
```
