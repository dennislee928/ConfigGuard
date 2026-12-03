# Changelog

## 0.1.3

- Comments in JSON settings files are no longer reported as findings.
- Bundles `configguard` 0.1.3 (cleaner redaction in fix previews).

## 0.1.2

- New `configguard.exclude` setting: glob patterns (e.g. `fixtures/**`) to
  leave out of diagnostics and fixes.
- Bundles `configguard` 0.1.2 (fixes a `.env` parser crash).

## 0.1.1

- When the selected findings can only be fixed by hand, the preview lists the
  manual steps (with file and line) and no longer offers to apply 0 changes.
- Bundles `configguard` 0.1.1 (fix and verify now agree).

## 0.1.0

- Initial release: diagnostics, hover evidence, quick fixes with redacted
  previews, Findings and Image Intelligence views, time-limited secret reveal,
  Workspace Trust support. Bundles the native `configguard` language server.
