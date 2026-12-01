# ConfigGuard Threat Model

ConfigGuard reads highly sensitive material (credentials, tokens, keys) and can
modify workspaces and remote secret stores. The tool itself is therefore a
high-value target. This document lists the threats we design against and the
mitigation that must exist before each capability ships.

## Assets

| Asset | Why it matters |
|---|---|
| Plaintext secrets found in the workspace | Disclosure = credential compromise |
| Generated replacement secrets | Disclosure defeats the remediation |
| Workspace files | Unauthorized writes can break or backdoor a project |
| Remote secret stores (GitHub/GitLab environments) | Wrong-target writes leak or overwrite production secrets |
| Live credentials (databases, services) | Accidental rotation causes outages |
| Intelligence cache | Poisoning leads to false "secure" verdicts |

## Trust boundaries

1. **Workspace content** — untrusted input (may be attacker-controlled in a PR).
2. **OCI registries, image layers, documentation** — untrusted input.
3. **External processes** (`docker`, `gh`, `glab`) — trusted only after path resolution.
4. **IDE ↔ LSP channel** — trusted local IPC, but output must stay redacted.
5. **CI runner** — non-interactive; no plaintext reveal, no implicit remote writes.

## Threats and mitigations

| Threat | Mitigation | Priority | Status |
|---|---|---|---|
| Secret in logs / reports / diagnostics | `SecretValue` (no plaintext Debug/Display/Serialize), central `Redactor`, redacting log writer, findings carry variable *names* only | P0 | Phase 0 ✔ |
| Malicious Docker image | Never auto-execute; runtime checks only with `--sandbox`, in an isolated Compose project with loopback-only random ports, torn down with volumes afterwards | P0 | Phase 6 ✔ |
| Malicious config file (parser DoS) | File size limit, recursion/depth limits, fuzzing of every parser | P0 | Phase 1 ✔ |
| Registry metadata SSRF | Scheme allow-list (https), redirect limit, block private/link-local IPs, `--offline` override | P0 | Phase 3 ✔ |
| Image layer path traversal | Safe tar extraction: reject `..`, absolute paths, device files; extract to memory/temp root only | P0 | Phase 3 ✔ |
| Decompression bomb | Caps on total bytes, file count, per-file size and wall-clock time | P0 | Phase 3 ✔ |
| Symlink attack | Canonicalize paths, refuse to follow links out of the workspace root | P0 | Phase 1 ✔ |
| CLI command injection | Never `sh -c`; argv arrays only; argument validation | P0 | Phase 5✔ |
| Malicious `gh`/`glab` binary on PATH | Resolve to absolute path, refuse workspace-relative binaries, show resolved path in preflight | P0 | Phase 5✔ |
| Wrong remote repository | Host, repo and environment shown and explicitly approved; recorded in plan | P0 | Phase 5✔ |
| TOCTOU between plan and apply | Per-file SHA-256 in plan, plan integrity hash, apply-time revalidation | P0 | Phase 4✔ |
| Accidental secret rotation | Lifecycle classification; `RotateLiveCredential` never granted implicitly | P0 | Phase 4✔ |
| Intelligence cache poisoning | Cache keyed by image digest, evidence provenance stored with each claim | P0 | Phase 3 ✔ |
| Prompt injection via docs (AI-assisted mode) | External text treated as data; AI has no execution capability | P1 | — |
| Malicious plugin | WASM sandbox with capability restrictions | P2 | — |

## Capability model

Each entry point runs under a profile (`configguard-core::capabilities`):

| Capability | IDE background | CLI scan | Approved apply |
|---|---|---|---|
| ReadWorkspace | ✓ | ✓ | ✓ |
| ReadImageMetadata | opt-in | opt-in | ✓ |
| DownloadImageLayers | — | opt-in (`--deep`) | opt-in |
| WriteWorkspace | — | — | ✓ |
| ExecuteSandbox | — | explicit (`--sandbox`) | explicit |
| RevealSecret | — | explicit (TTY) | explicit (TTY) |
| WriteRemoteSecrets | — | — | explicit |
| RotateLiveCredential | — | — | separate approval |

The gate is enforced inside adapters at the I/O boundary, not in the UI.
`--offline` revokes every network capability regardless of other grants.

## Known limits

- Registry SSRF guard resolves hosts before connecting; a DNS rebinding between
  that check and the HTTP client's own resolution remains a residual risk.
  Use `--offline` (default for scans unless `--intelligence auto`) to avoid
  all network access.
- Transaction backups (`.configguard/backups/<tx>/`) keep the pre-change
  files, including replaced literals, so rollback is possible. They are
  owner-only and gitignored; delete them once a change is verified.
- GitHub/GitLab secrets cannot be read back, so remote provisioning cannot be
  rolled back automatically; overwrites require `--overwrite`.
- Registry access is anonymous; private registries need explicit
  `--allow-private-registry` and are never contacted by default.

- Rust does not prevent secrets reaching swap, core dumps or child processes.
  `zeroize` reduces, but does not eliminate, in-memory copies.
- Runtime verification only proves behaviour for the tested environment.
- Dynamic intelligence cannot analyze every image; unknown evidence is reported
  as `unknown` and never triggers destructive auto-fixes.
