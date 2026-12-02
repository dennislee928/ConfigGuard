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
    /// Variables the plan manages, as (project directory, variable); the
    /// directory is relative to the workspace root (`""` for the root).
    /// `Some`: only unresolved references to these, inside that project, can
    /// fail the check; others pre-date the plan and are reported separately.
    /// `None` (no plan): every unresolved reference fails.
    pub managed_vars: Option<Vec<(String, String)>>,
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
    let (in_scope, pre_existing): (Vec<&String>, Vec<&String>) =
        unresolved
            .into_iter()
            .partition(|w| match &input.managed_vars {
                None => true,
                Some(vars) => vars.iter().any(|(dir, var)| {
                    w.contains(&format!("`{var}`"))
                        && (dir.is_empty() || w.contains(&format!("({dir}/")))
                }),
            });
    out.push(if in_scope.is_empty() {
        Check::new(
            "static:effective-config",
            Level::Static,
            "Every required secret reference resolves",
            CheckStatus::Pass,
            if input.managed_vars.is_some() {
                "every variable managed by the plan resolves"
            } else {
                "effective configuration resolves"
            },
        )
    } else {
        Check::new(
            "static:effective-config",
            Level::Static,
            "Every required secret reference resolves",
            CheckStatus::Fail,
            join(&in_scope),
        )
    });
    if !pre_existing.is_empty() {
        out.push(Check::new(
            "static:pre-existing",
            Level::Static,
            "Unresolved references not managed by this plan (pre-existing)",
            CheckStatus::Skipped,
            join(&pre_existing),
        ));
    }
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

fn join(items: &[&String]) -> String {
    items
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join("; ")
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
            managed_vars: None,
            dotenv_files: vec![(".env".into(), true)],
        });
        assert_eq!(c[0].status, CheckStatus::Fail);
        assert_eq!(c[1].status, CheckStatus::Fail);
        assert_eq!(c[2].status, CheckStatus::Pass);
    }

    #[test]
    fn pre_existing_unresolved_references_do_not_fail_a_plan() {
        let c = static_checks(&StaticInput {
            remediated: vec!["A".into()],
            current: vec![],
            resolution_warnings: vec![
                "service `x`: required variable `JWT_SECRET` is not set (a/compose.yaml:3:7)"
                    .into(),
                "service `y`: required variable `DB_PASSWORD` is not set (b/compose.yaml:4:7)"
                    .into(),
            ],
            managed_vars: Some(vec![("b".into(), "DB_PASSWORD".into())]),
            dotenv_files: vec![],
        });
        assert_eq!(c[0].status, CheckStatus::Pass);
        assert_eq!(
            c[1].status,
            CheckStatus::Fail,
            "managed variable unresolved"
        );
        assert!(c[1].detail.contains("DB_PASSWORD") && !c[1].detail.contains("JWT_SECRET"));
        assert_eq!(c[2].status, CheckStatus::Skipped);
        assert!(c[2].detail.contains("JWT_SECRET"));

        let only_pre_existing = static_checks(&StaticInput {
            remediated: vec!["A".into()],
            current: vec![],
            resolution_warnings: vec![
                "service `x`: required variable `JWT_SECRET` is not set (a/compose.yaml:3:7)"
                    .into(),
            ],
            managed_vars: Some(vec![("b".into(), "JWT_SECRET".into())]),
            dotenv_files: vec![],
        });
        // Same variable name, different project: still pre-existing.
        assert_eq!(only_pre_existing[1].status, CheckStatus::Pass);
        assert_eq!(only_pre_existing[2].status, CheckStatus::Skipped);
    }
}
