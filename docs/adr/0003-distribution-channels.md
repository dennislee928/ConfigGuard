# ADR-0003: Distribution channels

- Status: accepted
- Date: 2026-12-01

## Decision
- **CLI**: GitHub Releases (6 native targets) + crates.io + Homebrew tap.
- **VS Code / Open VSX**: platform-specific VSIX (`vsce package --target`), each
  bundling the matching native binary run as `configguard lsp`.
- **GitHub Action**: source in `integrations/github-action/`, mirrored to the
  public repo `dennislee928/configguard-action` (Marketplace requires
  `action.yml` at the repo root and no workflow files in that repo).

## Consequences
One version number across all channels; release workflows derive every
artifact from the same tag.
