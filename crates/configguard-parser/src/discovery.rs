//! File classification (pure: path → kind). Walking the filesystem is done by
//! `configguard-adapters`.

use crate::ir::FileKind;

/// Classify a workspace-relative path (with `/` separators).
pub fn classify(path: &str) -> Option<FileKind> {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let yamlish = ext == "yaml" || ext == "yml";

    if yamlish && (lower.contains(".github/workflows/") || lower.starts_with(".github/workflows/"))
    {
        return Some(FileKind::GithubWorkflow);
    }
    if name == ".gitlab-ci.yml" || name == ".gitlab-ci.yaml" {
        return Some(FileKind::GitlabCi);
    }
    if yamlish
        && (name.starts_with("compose.")
            || name.starts_with("docker-compose.")
            || name.starts_with("compose-")
            || name.starts_with("docker-compose-")
            || name.ends_with(".compose.yaml")
            || name.ends_with(".compose.yml"))
    {
        return Some(FileKind::Compose);
    }
    if name == "dockerfile"
        || name.starts_with("dockerfile.")
        || name.ends_with(".dockerfile")
        || name == "containerfile"
        || name.starts_with("containerfile.")
    {
        return Some(FileKind::Dockerfile);
    }
    if name == ".env" || name.starts_with(".env.") || ext == "env" {
        return Some(FileKind::DotEnv);
    }
    if is_lockfile(name) {
        return None;
    }
    match ext {
        "yaml" | "yml" => Some(FileKind::Yaml),
        "json" => Some(FileKind::Json),
        "toml" => Some(FileKind::Toml),
        "ini" | "cfg" | "conf" | "cnf" => Some(FileKind::Ini),
        "properties" => Some(FileKind::Properties),
        _ => None,
    }
}

/// Example/template files: findings there are informational (placeholders expected).
pub fn is_example_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    ["example", "sample", "template", "dist", "tpl"]
        .iter()
        .any(|w| {
            name.contains(&format!(".{w}"))
                || name.contains(&format!("{w}."))
                || name.contains(&format!("-{w}"))
        })
}

fn is_lockfile(name: &str) -> bool {
    matches!(
        name,
        "package-lock.json"
            | "npm-shrinkwrap.json"
            | "composer.lock"
            | "cargo.lock"
            | "pnpm-lock.yaml"
            | "yarn.lock"
    ) || name.ends_with(".lock")
        || name.ends_with(".min.json")
        || name == "tsconfig.json"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies() {
        assert_eq!(classify("compose.yaml"), Some(FileKind::Compose));
        assert_eq!(
            classify("deploy/docker-compose.prod.yml"),
            Some(FileKind::Compose)
        );
        assert_eq!(classify("compose.override.yaml"), Some(FileKind::Compose));
        assert_eq!(classify("Dockerfile"), Some(FileKind::Dockerfile));
        assert_eq!(classify("api/Dockerfile.dev"), Some(FileKind::Dockerfile));
        assert_eq!(classify("Containerfile"), Some(FileKind::Dockerfile));
        assert_eq!(classify(".env"), Some(FileKind::DotEnv));
        assert_eq!(classify(".env.production"), Some(FileKind::DotEnv));
        assert_eq!(
            classify(".github/workflows/ci.yml"),
            Some(FileKind::GithubWorkflow)
        );
        assert_eq!(classify(".gitlab-ci.yml"), Some(FileKind::GitlabCi));
        assert_eq!(classify("config/app.yaml"), Some(FileKind::Yaml));
        assert_eq!(classify("package-lock.json"), None);
        assert_eq!(classify("settings.toml"), Some(FileKind::Toml));
        assert_eq!(classify("main.rs"), None);
    }

    #[test]
    fn example_files() {
        assert!(is_example_file(".env.example"));
        assert!(is_example_file("config/settings.sample.yaml"));
        assert!(!is_example_file(".env"));
    }
}
