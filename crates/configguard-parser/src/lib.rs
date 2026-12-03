//! ConfigGuard parsers. This crate performs no I/O: it receives file text and
//! produces a configuration IR with exact source spans.
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod ci;
pub mod compose;
pub mod discovery;
pub mod dockerfile;
pub mod dotenv;
pub mod error;
pub mod generic;
pub mod ir;
pub mod limits;
pub mod patch;
pub mod project;
pub mod resolver;
pub mod shell_words;
pub mod template;
pub mod yaml;

pub use discovery::{classify, is_example_file};
pub use error::ParseError;
pub use ir::{ConfigEntry, EntryContext, EnvAssignment, FileKind, ParsedFile, SourceFile, Spanned};
pub use template::{Resolution, Segment, Template, VarOp, VarRef};

use limits::MAX_FILE_BYTES;

/// Parse one source file into the configuration IR. Never panics on malformed
/// input: syntax problems are reported in [`ParsedFile::errors`].
pub fn parse_file(src: &SourceFile) -> ParsedFile {
    let mut out = ParsedFile {
        file: src.path.clone(),
        kind: Some(src.kind),
        ..Default::default()
    };
    if src.text.len() > MAX_FILE_BYTES {
        out.errors.push(ParseError::TooLarge {
            file: src.path.clone(),
            limit: MAX_FILE_BYTES,
        });
        return out;
    }
    let file = src.path.as_str();
    let text = src.text.as_str();
    match src.kind {
        FileKind::DotEnv => {
            let (model, entries) = dotenv::parse_dotenv(file, text);
            out.entries = entries;
            out.dotenv = Some(model);
        }
        FileKind::Dockerfile => {
            let (model, entries) = dockerfile::parse_dockerfile(file, text);
            out.entries = entries;
            out.dockerfile = Some(model);
        }
        FileKind::Toml => out.entries = generic::parse_key_values(file, text, false),
        FileKind::Ini => out.entries = generic::parse_key_values(file, text, false),
        FileKind::Properties => out.entries = generic::parse_key_values(file, text, true),
        FileKind::Compose
        | FileKind::Yaml
        | FileKind::Json
        | FileKind::GithubWorkflow
        | FileKind::GitlabCi => {
            // JSON with comments (VS Code settings, tsconfig): blank the comments
            // out byte-for-byte so spans stay valid.
            let stripped;
            let text = if src.kind == FileKind::Json {
                stripped = generic::blank_json_comments(text);
                stripped.as_str()
            } else {
                text
            };
            let docs = match yaml::parse_yaml(file, text) {
                Ok(d) => d,
                Err(e) => {
                    out.errors.push(e);
                    return out;
                }
            };
            for root in &docs {
                match src.kind {
                    FileKind::Compose => {
                        let (model, entries) = compose::parse_compose(file, text, root);
                        out.entries.extend(entries);
                        out.compose = Some(model);
                    }
                    FileKind::GithubWorkflow => out
                        .entries
                        .extend(ci::parse_github_workflow(file, text, root)),
                    FileKind::GitlabCi => out.entries.extend(ci::parse_gitlab_ci(file, text, root)),
                    _ => out.entries.extend(generic::flatten_yaml(
                        file,
                        text,
                        root,
                        &EntryContext::Generic,
                    )),
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_file_reports_syntax_errors() {
        let src = SourceFile::new("bad.yaml", FileKind::Yaml, "a: [unclosed");
        let p = parse_file(&src);
        assert!(p.entries.is_empty());
        assert!(matches!(p.errors[0], ParseError::Syntax { .. }));
    }

    #[test]
    fn debug_output_never_contains_values() {
        let src = SourceFile::new(
            ".env",
            FileKind::DotEnv,
            "DB_PASSWORD=very-secret-value-123\n",
        );
        let p = parse_file(&src);
        assert!(!format!("{p:?}").contains("very-secret-value-123"));
    }
}
