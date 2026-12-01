# Compose conformance cases

Each directory is resolved both by `configguard_parser::resolver` and by
`docker compose config --format json`; effective `environment` and `image`
of every active service must match (`crates/configguard-parser/tests/differential_compose.rs`).

Files: `compose.yaml`, optional `compose.override.yaml`, optional `.env`,
optional env files, optional `shell.env` (simulated shell environment),
optional `profiles` (one profile per line).
All values are fake.
