# CG-CI-001: Hardcoded secret in CI configuration

<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->

| | |
|---|---|
| Rule | `CG-CI-001` (`hardcoded-ci-secret`) |
| Default severity | high |
| Tags | security, secrets, ci, CWE-798 |

## Description

A CI workflow contains a literal credential instead of a reference to the CI secret store.

## Remediation

Store it as a repository/environment secret (`configguard secrets sync`) and reference it (`${{ secrets.NAME }}` / masked GitLab variable).

## Commands

```sh
configguard explain CG-CI-001
configguard fix --interactive
```
