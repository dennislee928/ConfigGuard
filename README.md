# ConfigGuard

**Dynamic configuration security intelligence, powered by Rust.**

ConfigGuard is a local-first, evidence-driven security engine that discovers,
understands, remediates and verifies credentials across container images,
application configuration and CI/CD pipelines — without relying on predefined
image catalogs.

> Status: pre-release. See [CHANGELOG.md](CHANGELOG.md), [docs/RELEASING.md](docs/RELEASING.md)
> and [benchmarks/README.md](benchmarks/README.md).

## Channels

| Channel | What you get |
|---|---|
| `configguard` CLI | `scan`, `explain`, `report` (terminal/JSON/SARIF), interactive `fix`, TUI `ui` |
| VS Code extension | Inline diagnostics, hover evidence, quick fixes, redacted diff previews |
| GitHub Action | `dennislee928/configguard-action@v1` — scan + SARIF upload to code scanning |

## Install

```sh
brew install dennislee928/tap/configguard          # macOS / Linux
cargo install configguard-cli                       # from crates.io
# or download an archive from GitHub Releases and verify it:
gh attestation verify configguard-<version>-<target>.tar.gz --repo dennislee928/ConfigGuard
```

VS Code: install [ConfigGuard](https://marketplace.visualstudio.com/items?itemName=jest-test-team.configguard)
from the Marketplace (`code --install-extension jest-test-team.configguard`).
GitHub Actions: [`uses: dennislee928/configguard-action@v1`](https://github.com/marketplace/actions/configguard-secret-scan).

## Quick start

```sh
configguard scan .                       # local-only scan
configguard scan . --format sarif -o configguard.sarif
configguard explain CG-CRED-002-1a2b3c4d # evidence behind a finding
configguard fix . --interactive          # plan → redacted diff → approve → apply → verify
configguard                              # interactive findings browser
```

## Principles

Rust-first · Image-agnostic · Evidence-driven · AI-optional · Local-first ·
Fail-safe (unknown ≠ safe, never auto-fixed) · Transactional · Idempotent ·
Least privilege · Auditable (no plaintext in logs) · Portable.

See [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md)
and [SECURITY.md](SECURITY.md).

## License

Apache-2.0
