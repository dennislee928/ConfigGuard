# Fixtures

All credentials in this directory are **fake test data**.

| Directory | Purpose |
|---|---|
| `vulnerable/` | Projects that must produce specific findings (asserted by tests / snapshots) |
| `secure/` | Projects that must produce **no** findings at or above `low` |
| `edge-cases/` | Parser and resolver edge cases (interpolation, overrides, heredocs, …) |
| `synthetic-images/` | Generated OCI image build contexts with randomized credential mechanisms |
| `compose-conformance/` | Inputs for differential testing against `docker compose config` |

Each `vulnerable/<case>/` may contain an `expected.json` listing the rule ids
and subjects that must be reported.

## Synthetic images

`synthetic-images/generate.py` deterministically generates image build contexts
whose credential variable names, defaults and consumption patterns are random,
so the intelligence engine cannot rely on image-specific rules.

```sh
python3 fixtures/synthetic-images/generate.py --set dev --count 12
python3 fixtures/synthetic-images/generate.py --set holdout --count 12   # never used for tuning
fixtures/synthetic-images/build.sh dev   # optional: docker build them as cg-synth/<name>:test
```

Every generated context includes `expected-contract.json`, the ground truth for
the credential-contract benchmark.
