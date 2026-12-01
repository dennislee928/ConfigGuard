# Benchmarks and release gates

ConfigGuard is measured on how well it handles **unknown** configuration and
images, not on how many rules it has (guidance §16).

| Dataset | Location | What it measures |
|---|---|---|
| Labeled detection corpus | `benchmarks/detection/cases.json` | Detector precision/recall on positive and negative cases (fake values) |
| Synthetic images — dev | `fixtures/synthetic-images/dev` | Credential-contract inference while developing |
| Synthetic images — **holdout** | `fixtures/synthetic-images/holdout` | Generalization; never used to tune rules |
| Adversarial | `crates/configguard-intelligence/tests/synthetic_benchmark.rs` | Decoys (comments, quoted strings, quoted heredocs, `unset`, labels) must not become verified claims |
| Public images | `crates/configguard-core/tests/public_images.rs` | Manually verified claims on real images (network, weekly) |
| Runtime | `crates/configguard-core/tests/runtime_docker.rs` | Fixed PostgreSQL/Redis accept new and reject old/default credentials |
| Performance | `crates/configguard-core/benches/scan.rs` | Scan time of 10 projects × 50 services |

## Release gates

| Gate | Target |
|---|---|
| Detection precision | ≥ 95% |
| Detection recall | ≥ 90% |
| Contract claim precision (holdout) | ≥ 95% |
| Remediation idempotency | 100% |
| Unauthorized secret writes | 0 |
| Plaintext leakage regressions | 0 |

Every gate is an automated test; `.github/workflows/benchmark.yml` reports
them in the job summary.

## Current results (2026-12-02)

| Gate | Result |
|---|---|
| Detection (34 cases) | precision 1.000, recall 1.000 |
| Contracts, dev / holdout (26 claims each) | precision 1.000, recall 1.000 |
| Adversarial decoys | 0 verified |
| postgres:17-alpine (L1+L4) | `POSTGRES_PASSWORD` consumption verified |
| Runtime (PostgreSQL SCRAM, Redis) | verified |
| Scan, 500 services | ≈ 0.28 s (Apple M-series, release) |

## Limitations (read before trusting the numbers)

- The synthetic generator and the inference rules were written by the same
  author; perfect scores on synthetic sets overstate real-world accuracy. The
  holdout set guards against tuning, not against shared blind spots.
- The detection corpus is small (34 cases). Two labels/rules were corrected
  after the first run and the change is recorded in the corpus (`note`).
- On real images, interprocedural shell logic (functions, `${!var}` indirect
  expansion, e.g. `file_env` in the official postgres image) is not followed:
  ConfigGuard then makes **no** claim rather than a wrong one.
- Grow the public dataset and keep the holdout set untouched when changing
  rules.
