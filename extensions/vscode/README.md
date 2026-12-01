# ConfigGuard for VS Code

**Find, explain, fix and verify secrets in your container and CI configuration — locally.**

ConfigGuard analyzes Docker Compose files, Dockerfiles, `.env` files, application
config (YAML/JSON/TOML/INI) and GitHub Actions / GitLab CI workflows, and shows
problems inline as you type.

## Features

- **Inline diagnostics** for hardcoded, weak, default and reused credentials,
  unsafe `${VAR:-default}` fallbacks, passwords inside connection URLs,
  provider tokens and private keys, disabled authentication, secrets in build
  `ARG`/`ENV` and on command lines, and hardcoded CI secrets.
- **Evidence on hover** — why it was flagged, how sure ConfigGuard is
  (*confirmed* vs *unverified*), which services are affected.
- **Quick fixes with a redacted preview** — ConfigGuard generates strong random
  values, moves them into a git-ignored `.env`, rewrites references as
  `${VAR:?VAR must be set}`, and shows you the diff with placeholders
  (`<generated:DB_PASSWORD>`) before anything changes. Every change is
  journaled and can be rolled back (`configguard rollback`).
- **Image intelligence** — reads the entrypoint scripts of images built from
  your workspace to learn which credentials an image really consumes, which
  defaults it falls back to, and whether it can run without authentication.
- **Findings view** grouped by severity, file or service, plus an
  **Image Intelligence** view of credential contracts.
- **Time-limited secret reveal** for generated values (trusted workspaces only).

## Privacy and safety

- Local-first: no telemetry; nothing leaves your machine unless you enable
  `configguard.intelligence: auto` (registry metadata only).
- Secret values are never placed in diagnostics, hovers, previews, logs or the
  language-server channel.
- In **untrusted workspaces** the extension only shows diagnostics.

## Settings

| Setting | Default | Description |
|---|---|---|
| `configguard.intelligence` | `local` | `auto` also reads image metadata from Docker and registries |
| `configguard.serverPath` | *(bundled)* | Use a different `configguard` binary |
| `configguard.revealTimeoutSeconds` | `20` | How long a revealed secret stays visible |

## Command line and CI

The same engine ships as the `configguard` CLI and as a GitHub Action
(`dennislee928/configguard-action`). See
[github.com/dennislee928/ConfigGuard](https://github.com/dennislee928/ConfigGuard).

## License

Apache-2.0
