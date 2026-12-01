# ADR-0001: Rust modular monolith with ports & adapters

- Status: accepted
- Date: 2026-12-01

## Context
ConfigGuard runs on developer machines (CLI, IDE) and CI runners. It parses
untrusted input and handles secrets. Distribution must be a single native binary
for macOS, Linux and Windows.

## Decision
- Rust for all analysis, security logic, CLI and LSP (memory safety for parsers,
  typed secret handling, native binaries).
- One Cargo workspace; crates follow a ports-and-adapters layering:
  `domain` (pure) ← `parser`/`analysis`/`intelligence`/`remediation`/`verification`
  ← `adapters` (I/O) ← `core` (orchestration + capability gate) ← `cli`/`lsp`.
- No microservices, no server, no database service. Local SQLite cache only.
- The VS Code extension is a thin TypeScript client of the Rust LSP.

## Consequences
- CLI, LSP and CI share one engine, so verdicts are consistent.
- Layering rules are checked in review and by `cargo deny` bans:
  `domain` has no I/O deps; `analysis` never spawns processes; CLI/LSP contain
  no detection logic.
