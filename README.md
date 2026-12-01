# ConfigGuard

**Dynamic configuration security intelligence, powered by Rust.**

ConfigGuard is a local-first, evidence-driven security engine that discovers,
understands, remediates and verifies credentials across container images,
application configuration and CI/CD pipelines — without relying on predefined
image catalogs.

> Status: under active development (pre-release).

## Channels

| Channel | What you get |
|---|---|
| `configguard` CLI | `scan`, `explain`, `report` (terminal/JSON/SARIF), interactive `fix`, TUI `ui` |
| VS Code extension | Inline diagnostics, hover evidence, quick fixes, redacted diff previews |
| GitHub Action | `dennislee928/configguard-action@v1` — scan + SARIF upload to code scanning |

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
