# ADR-0005: Runtime verification through a Compose sandbox instead of testcontainers

- Status: accepted (approved by the maintainer as a change to the original plan, 2026-12-03)
- Date: 2026-12-03

## Context
The original plan named the `testcontainers` crate for Phase 6 runtime
verification (`verify --level runtime`). Runtime checks have to start the
user's *own* services, using their Compose files, images, health checks and
remediated `.env`. They must not start generic, test-defined containers.

## Decision
Runtime verification runs the user's Compose project in an isolated sandbox:
- a unique project name;
- an override file that publishes the ports only on `127.0.0.1`;
- `docker compose up` / `down`, run through the process adapter (absolute
  binary path, no shell) and gated by `Capability::ExecuteSandbox`, which
  requires `--sandbox`.

Authentication is then checked over the real wire protocols
(`configguard-verification::protocols`, currently Postgres and Redis):
- the new credential must be accepted;
- unauthenticated access must be rejected;
- old and well-known default credentials must be rejected.

The decision logic sits behind a `Prober` trait so it can be unit-tested
without Docker.

## Consequences
- What gets verified is the configuration the user will actually run, not a
  test approximation of it.
- One fewer heavy dependency. Docker access stays behind the existing
  capability gate and process adapter.
- The real-container test (`crates/configguard-core/tests/runtime_docker.rs`)
  is opt-in with `CONFIGGUARD_DOCKER_TESTS=1`, because it needs Docker and
  network access to pull images. Verified on 2026-12-03: Postgres and Redis
  each accept the new credential and reject unauthenticated access plus 10
  old or default credentials.
- A container that is merely "running" is never reported as Verified (the
  Phase 6 DoD).
