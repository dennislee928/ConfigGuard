//! Static verification: remediated findings are gone, required variables
//! resolve, and secret dotenv files are not version-controlled.

use crate::report::{Check, CheckStatus, Level};

#[derive(Debug, Clone, Default)]
pub struct StaticInput {
    /// Finding ids the plan claimed to remediate.
    pub remediated: Vec<String>,
    /// Finding ids reported by a fresh scan.
    pub current: Vec<String>,
    /// Compose resolution warnings (e.g. required variable not set).
    pub resolution_warnings: Vec<String>,
    /// (dotenv path, ignored by VCS) for dotenv files written by the plan.
    pub dotenv_files: Vec<(String, bool)>,
}

pub fn static_checks(input: &StaticInput) -> Vec<Check> {
    let mut out = vec![];
    let still: Vec<&String> = input
        .remediated
        .iter()
        .filter(|id| input.current.contains(id))
        .collect();
    out.push(if input.remediated.is_empty() {
        Check::new(
            "static:findings",
            Level::Static,
            "Remediated findings are no longer reported",
            CheckStatus::Skipped,
            "no remediation plan",
        )
    } else if still.is_empty() {
        Check::new(
            "static:findings",
            Level::Static,
            "Remediated findings are no longer reported",
            CheckStatus::Pass,
            format!("{} finding(s) resolved", input.remediated.len()),
        )
    } else {
        Check::new(
            "static:findings",
            Level::Static,
            "Remediated findings are no longer reported",
            CheckStatus::Fail,
            format!(
                "still reported: {}",
                still
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    });
    let unresolved: Vec<&String> = input
        .resolution_warnings
        .iter()
        .filter(|w| w.contains("required variable"))
        .collect();
    out.push(if unresolved.is_empty() {
        Check::new(
            "static:effective-config",
            Level::Static,
            "Every required secret reference resolves",
            CheckStatus::Pass,
            "effective configuration resolves",
        )
    } else {
        Check::new(
            "static:effective-config",
            Level::Static,
            "Every required secret reference resolves",
            CheckStatus::Fail,
            unresolved
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("; "),
        )
    });
    for (path, ignored) in &input.dotenv_files {
        out.push(Check::new(
            &format!("static:vcs:{path}"),
            Level::Static,
            format!("`{path}` is excluded from version control"),
            if *ignored {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            if *ignored {
                "ignored by git"
            } else {
                "not ignored: secrets could be committed"
            },
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_remaining_and_unresolved() {
        let c = static_checks(&StaticInput {
            remediated: vec!["A".into(), "B".into()],
            current: vec!["B".into()],
            resolution_warnings: vec![
                "service `x`: required variable `DB_PASSWORD` is not set".into(),
            ],
            dotenv_files: vec![(".env".into(), true)],
        });
        assert_eq!(c[0].status, CheckStatus::Fail);
        assert_eq!(c[1].status, CheckStatus::Fail);
        assert_eq!(c[2].status, CheckStatus::Pass);
    }
}
