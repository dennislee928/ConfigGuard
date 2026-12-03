# Changelog

## 0.1.3 (2026-12-03)

- JSON files with comments (`.vscode/settings.json`, `tsconfig.json`) are
  parsed with the comments ignored; comment text is no longer reported as a
  weak credential.
- Redaction replaces purely alphabetic secrets only as whole words, so a value
  such as `secret` no longer turns "secrets" into "[REDACTED]s" in diffs and
  messages. Secrets containing digits or symbols are still redacted everywhere.

## 0.1.2 (2026-12-03)

- Fix a crash in the `.env` parser when a quoted value contains a backslash
  before a non-ASCII character (found by fuzzing).
- VS Code: new `configguard.exclude` setting (glob patterns, like
  `scan --exclude`) to leave folders such as test data out of diagnostics.

## 0.1.1 (2026-12-02)

- `fix` runs the same static verification as `verify --level static`, so the
  two commands always reach the same verdict.
- Unset `${VAR:?}` references that a fix plan does not manage are reported as
  pre-existing (SKIP) instead of failing the fix.
- A fix with only manual steps changes nothing: no transaction, no
  "verification passed" message, and the previous plan is kept for `verify`.
- Manual steps include `file:line`; the summary counts manual steps correctly.
- VS Code: no "Apply 0 change(s)" prompt when only manual steps remain.

## 0.1.0 (2026-12-02)

- Rust engine: Compose/Dockerfile/dotenv/YAML/JSON/TOML/INI/CI parsers with
  source maps, Compose semantic resolver (differential-tested against
  `docker compose config`), secret dependency graph.
- Detection: hardcoded, weak, default, unsafe fallback, reused, connection
  string, provider tokens, empty/disabled authentication, build and
  process-argument exposure, CI secrets, image defaults, secrets not consumed
  by images.
- Dynamic image intelligence: build contexts (L0), registry/Docker metadata
  (L1), provenance (L2), hardened layer reading (L4), credential contracts
  with per-claim evidence status.
- Remediation: lifecycle-aware planning, CSPRNG generation, redacted diffs,
  transactional apply with journal, rollback; `secrets sync` to GitHub,
  GitLab, keychain; verification (static, build, runtime sandbox, CI).
- Interfaces: interactive CLI and TUI, language server, VS Code extension,
  GitHub Action.
