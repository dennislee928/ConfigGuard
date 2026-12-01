# ConfigGuard Secret Scan

Find hardcoded, weak, default and reused credentials in **Docker Compose**,
**Dockerfiles**, **`.env`**, application config and **CI workflows** — and
see them as code scanning alerts on your pull requests.

ConfigGuard explains *why* each credential is unsafe (with evidence and a
confirmed/unverified confidence), and its CLI can fix and verify them
(`configguard fix --interactive`).

## Usage

```yaml
name: ConfigGuard
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # upload SARIF to code scanning

jobs:
  configguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dennislee928/configguard-action@v1
        with:
          fail-on: high
```

### Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Directory or file to scan |
| `version` | `latest` | CLI version (`v0.1.0`) or `latest` |
| `fail-on` | `high` | Fail when a finding has at least this severity (`info`…`critical`, `never`) |
| `intelligence` | `off` | `auto` also reads image metadata from registries (network) |
| `upload-sarif` | `true` | Upload results to code scanning |
| `sarif-category` | `configguard` | Code scanning category |
| `args` | | Extra `configguard scan` arguments, e.g. `--exclude 'test/**'` |
| `token` | `github.token` | Used to download the release and verify its attestation |

### Outputs

| Output | Description |
|---|---|
| `findings-count` | Number of findings |
| `sarif-file` | Path of the SARIF report |
| `exit-code` | `0` clean, `1` findings at/above `fail-on`, `2` usage error, `3` internal error |

### Examples

Report without failing the build:

```yaml
      - uses: dennislee928/configguard-action@v1
        with:
          fail-on: never
```

Scan one service directory, excluding test fixtures:

```yaml
      - uses: dennislee928/configguard-action@v1
        with:
          path: services/api
          args: --exclude 'testdata/**'
```

## Security

- The action downloads the `configguard` release for the runner, verifies the
  **SHA-256 checksum** and the **GitHub build provenance attestation**
  (`gh attestation verify`) before running it.
- Scans run with `--offline` unless `intelligence: auto` is set.
- Reports and job summaries contain variable names and locations, never
  secret values.

## License

Apache-2.0 · Source: [dennislee928/ConfigGuard](https://github.com/dennislee928/ConfigGuard)
