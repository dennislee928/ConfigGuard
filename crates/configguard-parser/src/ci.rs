//! CI/CD configuration: GitHub Actions workflows and GitLab CI.

use crate::compose::inner_range;
use crate::generic::flatten_yaml;
use crate::ir::{ConfigEntry, EntryContext, span};
use crate::template::Template;
use crate::yaml::YamlNode;

fn env_map(
    file: &str,
    text: &str,
    node: Option<&YamlNode>,
    path: &str,
    ctx: &EntryContext,
) -> Vec<ConfigEntry> {
    let Some(node) = node else { return vec![] };
    node.entries()
        .filter_map(|(k, kn, v)| {
            let val = v.scalar_value()?;
            Some(ConfigEntry {
                file: file.into(),
                key: k.to_string(),
                path: format!("{path}.{k}"),
                raw: Some(val.clone()),
                template: Some(Template::parse(val.expose())),
                key_span: span(file, text, kn.span.clone()),
                value_span: Some(span(file, text, inner_range(v))),
                context: ctx.clone(),
            })
        })
        .collect()
}

/// GitHub Actions workflow: env (workflow/job/step), `with` inputs, service and container credentials.
pub fn parse_github_workflow(file: &str, text: &str, root: &YamlNode) -> Vec<ConfigEntry> {
    let mut out = env_map(
        file,
        text,
        root.get("env"),
        "env",
        &EntryContext::CiVariable { job: None },
    );
    for (job_id, _, job) in root
        .get("jobs")
        .map(|j| j.entries().collect::<Vec<_>>())
        .unwrap_or_default()
    {
        let jctx = EntryContext::CiVariable {
            job: Some(job_id.to_string()),
        };
        out.extend(env_map(
            file,
            text,
            job.get("env"),
            &format!("jobs.{job_id}.env"),
            &jctx,
        ));
        if let Some(container) = job.get("container") {
            out.extend(env_map(
                file,
                text,
                container.get("env"),
                &format!("jobs.{job_id}.container.env"),
                &jctx,
            ));
            out.extend(env_map(
                file,
                text,
                container.get("credentials"),
                &format!("jobs.{job_id}.container.credentials"),
                &jctx,
            ));
        }
        for (svc, _, s) in job
            .get("services")
            .map(|s| s.entries().collect::<Vec<_>>())
            .unwrap_or_default()
        {
            let p = format!("jobs.{job_id}.services.{svc}");
            out.extend(env_map(
                file,
                text,
                s.get("env"),
                &format!("{p}.env"),
                &jctx,
            ));
            out.extend(env_map(
                file,
                text,
                s.get("credentials"),
                &format!("{p}.credentials"),
                &jctx,
            ));
        }
        for (i, step) in job
            .get("steps")
            .and_then(YamlNode::as_seq)
            .unwrap_or(&[])
            .iter()
            .enumerate()
        {
            let step_name = step
                .get("name")
                .or_else(|| step.get("id"))
                .or_else(|| step.get("uses"))
                .and_then(YamlNode::as_scalar)
                .map(str::to_string);
            let base = format!("jobs.{job_id}.steps[{i}]");
            out.extend(env_map(
                file,
                text,
                step.get("env"),
                &format!("{base}.env"),
                &jctx,
            ));
            let ictx = EntryContext::CiInput {
                job: Some(job_id.to_string()),
                step: step_name,
            };
            out.extend(env_map(
                file,
                text,
                step.get("with"),
                &format!("{base}.with"),
                &ictx,
            ));
        }
    }
    out
}

const GITLAB_RESERVED: &[&str] = &[
    "stages",
    "variables",
    "default",
    "include",
    "workflow",
    "image",
    "services",
    "cache",
    "before_script",
    "after_script",
    "spec",
];

/// GitLab CI: global and job-level `variables` (scalar or `{value: ...}` form).
pub fn parse_gitlab_ci(file: &str, text: &str, root: &YamlNode) -> Vec<ConfigEntry> {
    let mut out = gitlab_vars(file, text, root.get("variables"), "variables", None);
    for (job, _, def) in root.entries() {
        if GITLAB_RESERVED.contains(&job) || def.as_map().is_none() {
            continue;
        }
        out.extend(gitlab_vars(
            file,
            text,
            def.get("variables"),
            &format!("{job}.variables"),
            Some(job),
        ));
    }
    out
}

fn gitlab_vars(
    file: &str,
    text: &str,
    node: Option<&YamlNode>,
    path: &str,
    job: Option<&str>,
) -> Vec<ConfigEntry> {
    let Some(node) = node else { return vec![] };
    let ctx = EntryContext::CiVariable {
        job: job.map(str::to_string),
    };
    let mut out = vec![];
    for (k, kn, v) in node.entries() {
        let vnode = if v.as_map().is_some() {
            v.get("value")
        } else {
            Some(v)
        };
        let Some(vn) = vnode else { continue };
        let Some(val) = vn.scalar_value() else {
            continue;
        };
        out.push(ConfigEntry {
            file: file.into(),
            key: k.to_string(),
            path: format!("{path}.{k}"),
            raw: Some(val.clone()),
            template: Some(Template::parse(val.expose())),
            key_span: span(file, text, kn.span.clone()),
            value_span: Some(span(file, text, inner_range(vn))),
            context: ctx.clone(),
        });
    }
    out
}

/// Fallback for unrecognized CI shapes.
pub fn generic_ci(file: &str, text: &str, root: &YamlNode) -> Vec<ConfigEntry> {
    flatten_yaml(file, text, root, &EntryContext::CiVariable { job: None })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yaml::parse_yaml;

    #[test]
    fn github() {
        let text = r#"on: push
env:
  GLOBAL_TOKEN: ${{ secrets.TOKEN }}
jobs:
  build:
    runs-on: ubuntu-latest
    services:
      db:
        image: postgres
        env:
          POSTGRES_PASSWORD: postgres
    steps:
      - name: login
        uses: docker/login-action@v3
        with:
          password: hardcoded-pass
        env:
          API_KEY: abc
"#;
        let root = parse_yaml("ci.yml", text).unwrap().remove(0);
        let e = parse_github_workflow(".github/workflows/ci.yml", text, &root);
        let keys: Vec<_> = e.iter().map(|e| e.path.as_str()).collect();
        assert!(keys.contains(&"env.GLOBAL_TOKEN"));
        assert!(keys.contains(&"jobs.build.services.db.env.POSTGRES_PASSWORD"));
        assert!(keys.contains(&"jobs.build.steps[0].with.password"));
        assert!(keys.contains(&"jobs.build.steps[0].env.API_KEY"));
        let with = e.iter().find(|e| e.key == "password").unwrap();
        assert!(
            matches!(&with.context, EntryContext::CiInput { step: Some(s), .. } if s == "login")
        );
    }

    #[test]
    fn gitlab() {
        let text = "variables:\n  DB_PASSWORD: secret1\n  X:\n    value: v\n    description: d\ntest:\n  script: [echo]\n  variables:\n    TOKEN: t0k3n\n";
        let root = parse_yaml(".gitlab-ci.yml", text).unwrap().remove(0);
        let e = parse_gitlab_ci(".gitlab-ci.yml", text, &root);
        assert_eq!(e.len(), 3);
        assert_eq!(e[1].raw.as_ref().unwrap().expose(), "v");
        assert_eq!(e[2].path, "test.variables.TOKEN");
    }
}
