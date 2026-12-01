# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Use GitHub's
private vulnerability reporting ("Security" tab → "Report a vulnerability")
on https://github.com/dennislee928/ConfigGuard.

Include affected version, reproduction steps and impact. We aim to acknowledge
within 3 business days and to ship a fix or mitigation within 30 days for
high-severity issues.

## Scope

In scope: plaintext secret leakage (logs, reports, diagnostics, plan files,
process arguments), unauthorized writes (workspace or remote), sandbox escapes,
parser crashes/DoS on crafted input, SSRF, path traversal, supply-chain issues
in release artifacts.

## Release integrity

Release binaries ship with `SHA256SUMS` and GitHub artifact attestations
(`gh attestation verify <file> --repo dennislee928/ConfigGuard`).
