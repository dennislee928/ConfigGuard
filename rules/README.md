# Rules

Rule data is embedded in the analysis crate so it ships with every binary:

- `crates/configguard-analysis/rules/credential/tokens.toml` — provider token formats (gitleaks-compatible subset)
- `crates/configguard-analysis/rules/credential/weak-passwords.txt` — very common passwords
- `crates/configguard-analysis/rules/credential/default-credentials.txt` — common default credential values

The rule catalog (ids, titles, help) lives in `crates/configguard-analysis/src/rules.rs`.
