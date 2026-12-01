# Changelog

## 0.1.0 (unreleased)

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
