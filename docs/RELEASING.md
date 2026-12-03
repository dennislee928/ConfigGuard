# Releasing ConfigGuard

## Status (v0.1.3, 2026-12-03)

| Channel | State |
|---|---|
| GitHub Release `v0.1.3` | Published: 6 archives, `SHA256SUMS`, attestations, 6 VSIX files |
| `dennislee928/configguard-action` | Published on the GitHub Marketplace: https://github.com/marketplace/actions/configguard-secret-scan (`v0.1.3`, `v1`; the mirrored action pins CLI `v0.1.3`) |
| Consumer demo | `dennislee928/configguard-action-demo` shows ConfigGuard alerts in code scanning |
| VS Code Marketplace | Published: `jest-test-team.configguard` 0.1.3 for all six platforms (the release workflow publishes automatically) |
| Homebrew | Published: `brew install dennislee928/tap/configguard` (tap `dennislee928/homebrew-tap`, 0.1.3) |
| Open VSX | Published: `jest-test-team.configguard` 0.1.3 for all six platforms (https://open-vsx.org/extension/jest-test-team/configguard; the release workflow publishes automatically) |
| crates.io | Published: all 10 `configguard-*` crates at 0.1.3 (`cargo install configguard-cli`; the release workflow publishes automatically) |
| Automation secrets | All set: `VSCE_PAT`, `OVSX_PAT`, `CARGO_REGISTRY_TOKEN`, `HOMEBREW_TAP_TOKEN`, `ACTION_MIRROR_TOKEN`; a `vX.Y.Z` tag publishes to every channel |

One tag produces every artifact: CLI archives for 6 targets, `SHA256SUMS`,
build-provenance attestations, 6 platform-specific VSIX files, crates,
the Homebrew formula and the GitHub Action release.

## Dry run (release candidate)

```sh
git tag v0.1.0-rc.1 && git push origin v0.1.0-rc.1
```

`release.yml` builds everything and creates a **prerelease** with archives,
checksums, attestations and VSIX files attached. Nothing is published to
crates.io, the Marketplaces, Homebrew or the action repository for `-rc` tags.

## Final release

1. Bump the version in `Cargo.toml` (`[workspace.package] version`) and
   `extensions/vscode/package.json` (they must match the tag; CI checks the
   extension), update `CHANGELOG.md` and `extensions/vscode/CHANGELOG.md`.
2. `git tag v0.1.0 && git push origin v0.1.0`.

## One-time setup (repository secrets)

| Secret | Used for | How to create |
|---|---|---|
| `VSCE_PAT` | Visual Studio Marketplace | Azure DevOps → User settings → Personal access tokens → **Organization: All accessible organizations**, scope **Marketplace → Manage** |
| `OVSX_PAT` | Open VSX | https://open-vsx.org → Settings → Access Tokens (after signing the publisher agreement and creating the namespace) |
| `CARGO_REGISTRY_TOKEN` | crates.io | https://crates.io/settings/tokens, scope `publish-new` + `publish-update` |
| `HOMEBREW_TAP_TOKEN` | `dennislee928/homebrew-tap` | Fine-grained PAT, *Contents: read & write* on the tap repo only |
| `ACTION_MIRROR_TOKEN` | `dennislee928/configguard-action` | Fine-grained PAT, *Contents: read & write* on the action repo only |
| `E2E_GH_TOKEN` + variable `E2E_REPO` | `e2e.yml` real provisioning test | Fine-grained PAT with *Secrets: read & write* on a disposable test repo |

Every publishing step is skipped when its secret is missing.

## Visual Studio Marketplace — first upload by hand

1. Sign in at https://marketplace.visualstudio.com/manage with a Microsoft
   account and **Create publisher**. The publisher ID `jest-test-team` is set in
   `extensions/vscode/package.json` → `"publisher"`; it must match the
   publisher you create.
2. Download the six `configguard-<platform>-<version>.vsix` files from the
   GitHub release (or build the host one locally with `just vsix`).
3. On the publisher page choose **New extension → Visual Studio Code** and
   upload one `.vsix` (for example `darwin-arm64`).
4. Open the extension's **⋯ → Update** and upload each remaining platform
   `.vsix` for the same version. The Marketplace serves the right one per
   platform.
5. Later releases are published automatically by `release.yml` once
   `VSCE_PAT` is set.

## GitHub Marketplace — the Action

1. Create the **public** repository `dennislee928/configguard-action` (empty)
   and add `ACTION_MIRROR_TOKEN` to this repository.
2. A final release mirrors `integrations/github-action/` there (no workflow
   files, `action.yml` at the root), pins the CLI version and moves `v1`.
3. In `configguard-action` open **Releases → Draft a new release**, pick the
   tag, tick **Publish this Action to the GitHub Marketplace**, choose the
   categories *Security* and *Code quality*, and publish (requires 2FA and
   accepting the Marketplace developer agreement once).

## Verifying a downloaded release

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify configguard-v0.1.0-x86_64-unknown-linux-gnu.tar.gz --repo dennislee928/ConfigGuard
```
