//! Apply planned edits in memory (with placeholders or real values) and
//! render redacted unified diffs.

use std::collections::BTreeMap;

use configguard_domain::SecretValue;
use similar::TextDiff;

use crate::plan::{ActionKind, Fragment, Plan, PlannedEdit, sha256_hex};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PreviewError {
    #[error("`{file}` changed since the plan was created (expected content at {start}..{end})")]
    Stale {
        file: String,
        start: usize,
        end: usize,
    },
    #[error("edit {start}..{end} is outside `{file}`")]
    OutOfBounds {
        file: String,
        start: usize,
        end: usize,
    },
    #[error("secret `{0}` has no value")]
    MissingSecret(String),
}

/// Render the replacement of one edit. `secret` returns the text to insert for a secret ref.
pub fn render_fragments(
    frags: &[Fragment],
    secret: &dyn Fn(&str) -> Option<String>,
) -> Result<String, PreviewError> {
    let mut out = String::new();
    for f in frags {
        match f {
            Fragment::Text { text } => out.push_str(text),
            Fragment::Secret { secret_ref } => out.push_str(
                &secret(secret_ref)
                    .ok_or_else(|| PreviewError::MissingSecret(secret_ref.clone()))?,
            ),
        }
    }
    Ok(out)
}

/// Apply edits to `text`, verifying each edit's expected content hash.
pub fn apply_edits(
    file: &str,
    text: &str,
    edits: &[PlannedEdit],
    secret: &dyn Fn(&str) -> Option<String>,
) -> Result<String, PreviewError> {
    let mut sorted: Vec<&PlannedEdit> = edits.iter().collect();
    sorted.sort_by_key(|e| (e.start, e.end));
    let mut out = String::with_capacity(text.len() + 256);
    let mut cursor = 0;
    for e in sorted {
        let Some(orig) = text.get(e.start..e.end) else {
            return Err(PreviewError::OutOfBounds {
                file: file.into(),
                start: e.start,
                end: e.end,
            });
        };
        if sha256_hex(orig.as_bytes()) != e.expected_sha256 || e.start < cursor {
            return Err(PreviewError::Stale {
                file: file.into(),
                start: e.start,
                end: e.end,
            });
        }
        out.push_str(&text[cursor..e.start]);
        out.push_str(&render_fragments(&e.replacement, secret)?);
        cursor = e.end;
    }
    out.push_str(&text[cursor..]);
    Ok(out)
}

fn placeholder(secret_ref: &str, plan: &Plan) -> String {
    let name = secret_ref.rsplit('#').next().unwrap_or(secret_ref);
    let captured = plan.actions.iter().any(
        |a| matches!(&a.kind, ActionKind::CaptureSecret { secret_ref: r, .. } if r == secret_ref),
    );
    if captured {
        format!("<moved:{name}>")
    } else {
        format!("<generated:{name}>")
    }
}

/// Unified diff of every patched file with secrets shown as placeholders.
/// Original lines that contained secrets are masked via `mask`.
pub fn redacted_diff(
    plan: &Plan,
    files: &BTreeMap<String, String>,
    mask: &dyn Fn(&str) -> String,
) -> Result<String, PreviewError> {
    let mut out = String::new();
    for a in &plan.actions {
        let ActionKind::PatchFile { file, edits } = &a.kind else {
            continue;
        };
        let before = files.get(file).cloned().unwrap_or_default();
        let after = apply_edits(file, &before, edits, &|r| Some(placeholder(r, plan)))?;
        // Mask both sides identically so unchanged secret lines do not show as changes.
        let before_masked = mask(&before);
        let after_masked = mask(&after);
        let diff = TextDiff::from_lines(&before_masked, &after_masked);
        let label_a = if files.contains_key(file) {
            format!("a/{file}")
        } else {
            "/dev/null".into()
        };
        out.push_str(
            &diff
                .unified_diff()
                .context_radius(2)
                .header(&label_a, &format!("b/{file}"))
                .to_string(),
        );
    }
    Ok(out)
}

/// A generated or captured secret, held only in memory during apply.
#[derive(Debug, Default)]
pub struct SecretBag(pub BTreeMap<String, SecretValue>);

impl SecretBag {
    pub fn lookup(&self, r: &str) -> Option<String> {
        self.0.get(r).map(|v| v.expose().to_string())
    }
}
