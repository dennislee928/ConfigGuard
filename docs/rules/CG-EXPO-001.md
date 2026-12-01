# CG-EXPO-001: Secret passed through build ARG/ENV

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-EXPO-001` (`secret-in-build-config`) |
| Default severity | high |
| Tags | security, secrets, containers, CWE-538 |

## Description

A secret is passed via Dockerfile `ARG`/`ENV` or Compose `build.args`. `ENV` values persist in the image configuration; `ARG` values are recorded in the image history.

## Remediation

Use BuildKit secret mounts (`RUN --mount=type=secret,id=...`) for build-time secrets and inject runtime secrets at deploy time.

## Commands

```sh
configguard explain CG-EXPO-001
configguard fix --interactive
```
