# ConfigGuard

**Find, explain, fix and verify secrets in container and CI configuration — locally.**

ConfigGuard is a local-first, evidence-driven security engine written in Rust.
It scans Docker Compose files, Dockerfiles, `.env` files, application config
(YAML/JSON/TOML/INI/properties) and GitHub Actions / GitLab CI workflows. It
then explains *why* each credential is unsafe, fixes what can be fixed safely,
and proves the fix worked.

[![VS Code Marketplace](https://img.shields.io/visual-studio-marketplace/v/jest-test-team.configguard?label=VS%20Code)](https://marketplace.visualstudio.com/items?itemName=jest-test-team.configguard)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-configguard--action-blue)](https://github.com/marketplace/actions/configguard-secret-scan)
[![Release](https://img.shields.io/github/v/release/dennislee928/ConfigGuard)](https://github.com/dennislee928/ConfigGuard/releases/latest)
[![CI](https://github.com/dennislee928/ConfigGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/dennislee928/ConfigGuard/actions/workflows/ci.yml)
[![REUSE status](https://api.reuse.software/badge/github.com/dennislee928/ConfigGuard)](https://api.reuse.software/info/github.com/dennislee928/ConfigGuard)
[![configguard-cli dependencies](https://deps.rs/crate/configguard-cli/latest/status.svg)](https://deps.rs/crate/configguard-cli)
[![configguard-core dependencies](https://deps.rs/crate/configguard-core/latest/status.svg)](https://deps.rs/crate/configguard-core)

## What it finds

| Rule | Finding |
|---|---|
| CG-CRED-001 | Hardcoded credential in a tracked file |
| CG-CRED-002 | Weak credential (short, guessable, common password) |
| CG-CRED-003 | Well-known default credential (`admin`, `changeme`, `postgres`, …) |
| CG-CRED-004 | Unsafe fallback such as `${DB_PASSWORD:-changeme}` |
| CG-CRED-005 | Same credential reused for different purposes |
| CG-CRED-006 | Password embedded in a connection URL |
| CG-CRED-007 | Secret defined but never used |
| CG-CRED-010 | Provider token or private key (AWS, GitHub, Slack, Stripe, …) |
| CG-AUTH-001 / 002 | Empty credential, or authentication explicitly disabled |
| CG-EXPO-001 / 002 | Secret in build `ARG`/`ENV` (image history) or on a command line |
| CG-CI-001 | Literal secret in a CI workflow |
| CG-IMG-001 / 002 | Image default credential in effect, or a secret the image never reads |

Every finding carries its evidence and a confidence: **confirmed** (read directly
from your files or image) or **unverified** (inferred). Uncertain findings are
never auto-fixed. Full rule docs: [docs/rules](docs/rules/README.md).

## Install

| Channel | Command |
|---|---|
| Homebrew (macOS / Linux) | `brew install dennislee928/tap/configguard` |
| Binary archive | Download from [Releases](https://github.com/dennislee928/ConfigGuard/releases/latest) (6 platforms) |
| VS Code | `code --install-extension jest-test-team.configguard` or search **ConfigGuard** in Extensions |
| GitHub Actions | `uses: dennislee928/configguard-action@v1` |

Verify a downloaded archive before running it:

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify configguard-v0.1.0-aarch64-apple-darwin.tar.gz --repo dennislee928/ConfigGuard
tar -xzf configguard-v0.1.0-aarch64-apple-darwin.tar.gz && sudo mv configguard /usr/local/bin/
```

Archives: `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` (`.zip`).

## CLI

Run inside a project folder:

```sh
configguard scan .                                  # findings in the terminal
configguard scan . -f sarif -o configguard.sarif    # SARIF for code scanning
configguard scan . -f json                          # JSON (schemas/finding.schema.json)
configguard explain CG-CRED-003                     # evidence, masked excerpt, impact, fix
configguard                                         # full-screen findings browser
configguard graph . --impact DB_PASSWORD            # which services a change affects
```

### Fix and verify

```sh
configguard fix . --interactive      # pick findings → redacted diff → approve → apply → re-check
configguard plan . && configguard diff . && configguard apply . --yes   # the same, step by step
configguard verify . --level static                 # findings gone, references resolve, .env ignored
configguard verify . --level build                  # no managed secret inside built images
configguard verify . --level runtime --sandbox      # new credential accepted, old/default rejected
configguard transaction list . && configguard rollback <tx-id>
```

Fixes generate strong random values into a git-ignored `.env` and rewrite
references as `${VAR:?VAR must be set}`. Plans never contain secret values,
every change is journaled with backups, and re-applying a plan is a no-op.
Generated values can be shown briefly with `configguard secrets reveal <NAME>`
(interactive terminal only).

### CI secrets

```sh
configguard plan . --target github --repo owner/name
configguard apply . --yes
configguard secrets sync --yes            # values go to `gh` via stdin, never argv
```

### Image intelligence

```sh
configguard image analyze ./services/api            # build context, offline
configguard image analyze postgres:17-alpine --deep # registry metadata + layers
configguard scan . --intelligence auto              # include images referenced by Compose
```

Useful flags: `--offline`, `--fail-on <severity|never>`, `--non-interactive`,
`--dry-run`, `--exclude <glob>`, `-v`.
Exit codes: `0` clean · `1` findings at/above `--fail-on` (default `high`) ·
`2` usage error · `3` internal error · `4` refused by policy · `5` verification inconclusive.

## VS Code extension

1. Install **ConfigGuard** (publisher `jest-test-team`). The scanner is bundled for your platform.
2. Open a folder with Compose files, Dockerfiles, `.env` or CI workflows.
3. Findings appear as squiggles; hover for evidence and confidence.
4. Quick fix (`Cmd/Ctrl + .`) → **ConfigGuard: fix … (preview changes)** opens a
   diff with secrets shown as `<generated:NAME>`. Nothing changes until you click **Apply**.
5. The ConfigGuard activity-bar icon has a **Findings** view (group by severity,
   file or service) and an **Image Intelligence** view.

Commands: *Fix all findings*, *Rescan workspace*, *Reveal a generated secret*.
Setting `configguard.intelligence`: `local` (default, no network) or `auto`.
In untrusted workspaces the extension only shows diagnostics.

## GitHub Action

```yaml
name: ConfigGuard
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dennislee928/configguard-action@v1
        with:
          fail-on: high
```

Findings appear in **Security → Code scanning** and in the job summary.
Example: [configguard-action-demo](https://github.com/dennislee928/configguard-action-demo).

## Privacy and safety

- Local-first: no telemetry; network access only with `--intelligence auto` or
  explicit image commands, never with `--offline`.
- Secret values never appear in reports, logs, diagnostics, plans or process arguments.
- Every side effect (writes, network, remote secrets, sandbox runs) passes a capability gate.
- Release binaries ship with checksums and signed build provenance.

See [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md),
[SECURITY.md](SECURITY.md) and [benchmarks/README.md](benchmarks/README.md).

## Development

```sh
cargo test --workspace          # Rust engine, CLI, LSP
just check                      # fmt + clippy + tests
just vsix                       # package the VS Code extension for this platform
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/RELEASING.md](docs/RELEASING.md).

## License

Apache-2.0
