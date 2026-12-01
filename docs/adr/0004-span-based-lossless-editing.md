# ADR-0004: Span-based lossless editing instead of a YAML CST editor

- Status: accepted
- Date: 2026-12-01

## Context
Remediation must patch Compose, Dockerfile, `.env`, CI and application config
files without disturbing comments, ordering or formatting. The original plan
named `yaml-edit` for YAML only.

## Decision
All parsers record exact byte spans for every key and value. Patches are
`TextEdit`s that replace one span and carry the SHA-256 of the text they expect
to replace (`configguard-parser::patch`). Overlapping or stale edits are
rejected; application is all-or-nothing.

## Consequences
- One editing mechanism for every file format, including Dockerfile and dotenv.
- Plans can be revalidated at apply time per edit (TOCTOU protection).
- Structural insertions (e.g. adding a `secrets:` block) are generated as text
  with indentation inferred from neighbouring spans; covered by round-trip
  property tests that re-parse the result.
