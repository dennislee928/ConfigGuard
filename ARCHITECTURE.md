# Architecture

```
                 ┌──────────────┐  ┌──────────────┐  ┌─────────────────┐
                 │ configguard  │  │ configguard  │  │ VS Code ext (TS)│
                 │  CLI / TUI   │  │  LSP server  │◄─┤ languageclient  │
                 └──────┬───────┘  └──────┬───────┘  └─────────────────┘
                        └────────┬────────┘          GitHub Action → CLI
                          ┌──────▼──────┐
                          │    core     │  engine · capability gate · reporting
                          └──┬───┬───┬──┘
       ┌──────────┬──────────┘   │   └───────────┬──────────────┐
 ┌─────▼────┐ ┌───▼──────┐ ┌─────▼───────┐ ┌─────▼──────┐ ┌─────▼───────┐
 │ parser   │ │ analysis │ │intelligence │ │remediation │ │verification │
 └─────┬────┘ └───┬──────┘ └─────┬───────┘ └─────┬──────┘ └─────┬───────┘
       └──────────┴──────┬───────┴───────────────┴──────────────┘
                   ┌─────▼─────┐        ┌───────────┐
                   │  domain   │        │ adapters  │ fs · process · docker · oci
                   └───────────┘        └───────────┘ providers · storage
```

| Crate | Responsibility | May do I/O? |
|---|---|---|
| `configguard-domain` | SecretValue, Finding, Evidence, CredentialContract, policies | No |
| `configguard-parser` | Lossless + semantic parsing of Compose, Dockerfile, .env, YAML/JSON/TOML/INI, CI files; source maps | No (receives bytes) |
| `configguard-analysis` | Secret dependency graph, detectors, strength, risk | No |
| `configguard-intelligence` | Image evidence collection & credential contract inference | Via collector traits only |
| `configguard-remediation` | Lifecycle classification, planning, patch generation, transactions | Planner: no |
| `configguard-verification` | Static / build / runtime verification | Via adapters |
| `configguard-adapters` | Filesystem, process, Docker, OCI, gh/glab, keychain, cache | Yes, gated |
| `configguard-core` | Orchestration, capability gate, reporting (terminal/JSON/SARIF) | Yes |
| `configguard-cli` | `configguard` binary, interactive terminal UI | via core |
| `configguard-lsp` | Language server (diagnostics, hover, code actions) | via core |

Data flow of a scan: discovery → parse (IR with `SourceSpan`) → resolve
(interpolation, overrides, precedence) → secret dependency graph → detectors
(+ credential contracts from intelligence) → findings → reporters.

See `THREAT_MODEL.md` and `docs/adr/` for the decisions behind this layout.
