# Contributing

1. Install Rust (the toolchain is pinned in `rust-toolchain.toml`) and `just`.
2. `just check` runs fmt, clippy (`-D warnings`) and all tests.
3. Every detector change needs fixtures in `fixtures/vulnerable` and/or
   `fixtures/secure` plus snapshot updates (`cargo insta review`).
4. Never print, log or serialize secret values. Use `SecretValue` and the
   redactor; reviewers grep for `.expose()` call sites.
5. Conventional commits (`feat(parser): …`, `fix(cli): …`).

Security issues: see `SECURITY.md`.
