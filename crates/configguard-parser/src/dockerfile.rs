//! Dockerfile / Containerfile parser: stages, ARG, ENV, LABEL, RUN (with
//! BuildKit secret mounts and heredocs), CMD/ENTRYPOINT.

use std::ops::Range;

use configguard_domain::SecretValue;

use crate::ir::{ConfigEntry, EntryContext, EnvAssignment, Spanned, span};
use crate::shell_words::{self, flag_pairs};
use crate::template::Template;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMount {
    pub id: Option<String>,
    pub env: Option<String>,
    pub target: Option<String>,
}

/// A `COPY`/`ADD` instruction: local sources (or another stage) copied to `dest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopySpec {
    pub sources: Vec<String>,
    pub dest: String,
    /// `--from=<stage|image>` when copying from another stage/image.
    pub from: Option<String>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub keyword: String,
    /// Byte range of the full logical instruction (continuation lines and heredoc body included).
    pub range: Range<usize>,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    pub index: usize,
    pub name: Option<String>,
    pub base: Spanned<String>,
    pub args: Vec<EnvAssignment>,
    pub envs: Vec<EnvAssignment>,
    pub labels: Vec<EnvAssignment>,
    pub secret_mounts: Vec<SecretMount>,
    pub cmd: Option<Vec<String>>,
    pub entrypoint: Option<Vec<String>>,
    pub user: Option<String>,
    pub copies_from: Vec<String>,
    pub copies: Vec<CopySpec>,
    pub workdir: Option<String>,
    pub instructions: Vec<Instruction>,
}

impl Stage {
    pub fn label(&self) -> String {
        self.name
            .clone()
            .unwrap_or_else(|| format!("stage-{}", self.index))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DockerfileModel {
    /// `ARG`s declared before the first `FROM`.
    pub global_args: Vec<EnvAssignment>,
    pub stages: Vec<Stage>,
}

impl DockerfileModel {
    pub fn final_stage(&self) -> Option<&Stage> {
        self.stages.last()
    }
}

/// A logical line assembled from physical lines; maps logical offsets back to the source.
struct Logical {
    text: String,
    /// (logical_start, physical_start, len)
    map: Vec<(usize, usize, usize)>,
    range: Range<usize>,
    line: u32,
}

impl Logical {
    fn to_phys(&self, off: usize) -> usize {
        for &(ls, ps, len) in self.map.iter().rev() {
            if off >= ls {
                return ps + (off - ls).min(len);
            }
        }
        self.range.start
    }

    fn phys_range(&self, r: Range<usize>) -> Range<usize> {
        let s = self.to_phys(r.start);
        let e = self.to_phys(r.end).max(s);
        s..e
    }
}

fn logical_lines(text: &str) -> Vec<Logical> {
    let escape = detect_escape(text);
    let mut out = vec![];
    let mut lines: Vec<(usize, &str)> = vec![];
    let mut off = 0;
    for l in text.split_inclusive('\n') {
        lines.push((off, l));
        off += l.len();
    }
    let mut i = 0;
    while i < lines.len() {
        let (start, raw) = lines[i];
        let first_line_no = i as u32 + 1;
        let content = raw.trim_end_matches(['\n', '\r']);
        let trimmed = content.trim_start();
        i += 1;
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut lg = Logical {
            text: String::new(),
            map: vec![],
            range: start..start + content.len(),
            line: first_line_no,
        };
        let mut seg_start = start + (content.len() - trimmed.len());
        let mut seg = trimmed;
        loop {
            let t = seg.trim_end();
            if let Some(body) = t.strip_suffix(escape) {
                lg.map.push((lg.text.len(), seg_start, body.len()));
                lg.text.push_str(body);
                lg.text.push(' ');
                // Continuation: comment lines inside continuations are skipped.
                let mut next = None;
                while i < lines.len() {
                    let (s2, r2) = lines[i];
                    i += 1;
                    let c2 = r2.trim_end_matches(['\n', '\r']);
                    let t2 = c2.trim_start();
                    if t2.starts_with('#') {
                        continue;
                    }
                    next = Some((s2 + (c2.len() - t2.len()), t2, s2 + c2.len()));
                    break;
                }
                match next {
                    Some((s2, t2, end)) => {
                        seg_start = s2;
                        seg = t2;
                        lg.range.end = end;
                    }
                    None => break,
                }
            } else {
                lg.map.push((lg.text.len(), seg_start, t.len()));
                lg.text.push_str(t);
                lg.range.end = seg_start + t.len();
                break;
            }
        }
        // Heredocs: `<<EOF`, `<<-EOF`, `<<"EOF"`.
        for d in heredoc_delims(&lg.text) {
            while i < lines.len() {
                let (s2, r2) = lines[i];
                i += 1;
                let c2 = r2.trim_end_matches(['\n', '\r']);
                lg.map.push((lg.text.len() + 1, s2, c2.len()));
                lg.text.push('\n');
                lg.text.push_str(c2);
                lg.range.end = s2 + c2.len();
                if c2.trim() == d {
                    break;
                }
            }
        }
        out.push(lg);
    }
    out
}

fn detect_escape(text: &str) -> char {
    for line in text.lines() {
        let t = line.trim();
        if !t.starts_with('#') {
            break;
        }
        let d = t.trim_start_matches('#').trim().to_ascii_lowercase();
        if let Some(v) = d.strip_prefix("escape=") {
            return v.trim().chars().next().unwrap_or('\\');
        }
    }
    '\\'
}

fn heredoc_delims(line: &str) -> Vec<String> {
    let mut out = vec![];
    let mut rest = line;
    while let Some(p) = rest.find("<<") {
        let after = rest[p + 2..].trim_start_matches('-');
        let after = after.trim_start_matches(['"', '\'']);
        let word: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !word.is_empty() {
            out.push(word);
        }
        rest = &rest[p + 2..];
    }
    out
}

pub fn parse_dockerfile(file: &str, text: &str) -> (DockerfileModel, Vec<ConfigEntry>) {
    let mut model = DockerfileModel::default();
    let mut entries = vec![];
    for lg in logical_lines(text) {
        let kw_len = lg.text.find(char::is_whitespace).unwrap_or(lg.text.len());
        let keyword = lg.text[..kw_len].to_ascii_uppercase();
        let args_off = lg.text[kw_len..]
            .find(|c: char| !c.is_whitespace())
            .map(|p| kw_len + p)
            .unwrap_or(lg.text.len());
        let args = &lg.text[args_off..];
        let instr = Instruction {
            keyword: keyword.clone(),
            range: lg.range.clone(),
            line: lg.line,
        };

        if keyword == "FROM" {
            model.stages.push(parse_from(
                file,
                text,
                &lg,
                args_off,
                model.stages.len(),
                instr,
            ));
            continue;
        }

        let stage_label = model
            .stages
            .last()
            .map(Stage::label)
            .unwrap_or_else(|| "global".into());
        match keyword.as_str() {
            "ARG" => {
                let assigns = parse_assignments(file, text, &lg, args_off, false);
                for a in &assigns {
                    entries.push(a.to_entry(
                        file,
                        format!("{stage_label}.ARG.{}", a.name),
                        EntryContext::DockerfileArg {
                            stage: stage_label.clone(),
                        },
                    ));
                }
                match model.stages.last_mut() {
                    Some(st) => st.args.extend(assigns),
                    None => model.global_args.extend(assigns),
                }
            }
            "ENV" | "LABEL" => {
                let legacy =
                    keyword == "ENV" && !args.split_whitespace().next().unwrap_or("").contains('=');
                let assigns = parse_assignments(file, text, &lg, args_off, legacy);
                if let Some(st) = model.stages.last_mut() {
                    for a in &assigns {
                        let ctx = if keyword == "ENV" {
                            EntryContext::DockerfileEnv {
                                stage: stage_label.clone(),
                            }
                        } else {
                            EntryContext::DockerfileLabel {
                                stage: stage_label.clone(),
                            }
                        };
                        entries.push(a.to_entry(
                            file,
                            format!("{stage_label}.{keyword}.{}", a.name),
                            ctx,
                        ));
                    }
                    if keyword == "ENV" {
                        st.envs.extend(assigns);
                    } else {
                        st.labels.extend(assigns);
                    }
                }
            }
            "RUN" | "CMD" | "ENTRYPOINT" | "HEALTHCHECK" => {
                let argv: Vec<(String, Range<usize>)> = command_words(args)
                    .into_iter()
                    .map(|(t, r)| (t, lg.phys_range(args_off + r.start..args_off + r.end)))
                    .collect();
                if let Some(st) = model.stages.last_mut() {
                    let plain: Vec<String> = argv.iter().map(|(t, _)| t.clone()).collect();
                    match keyword.as_str() {
                        "RUN" => st.secret_mounts.extend(secret_mounts(args)),
                        "CMD" => st.cmd = Some(plain),
                        "ENTRYPOINT" => st.entrypoint = Some(plain),
                        _ => {}
                    }
                }
                for p in flag_pairs(&argv) {
                    entries.push(ConfigEntry {
                        file: file.into(),
                        key: p.flag.clone(),
                        path: format!("{stage_label}.{keyword}.{}", p.flag),
                        raw: Some(SecretValue::new(p.value.clone())),
                        template: Some(Template::parse(&p.value)),
                        key_span: span(file, text, p.flag_range.clone()),
                        value_span: Some(span(file, text, p.value_range.clone())),
                        context: EntryContext::DockerfileCommandArg {
                            stage: stage_label.clone(),
                            instruction: keyword.clone(),
                        },
                    });
                }
            }
            "USER" => {
                if let Some(st) = model.stages.last_mut() {
                    st.user = Some(args.trim().to_string());
                }
            }
            "COPY" | "ADD" => {
                if let Some(st) = model.stages.last_mut() {
                    let mut from = None;
                    let mut paths = vec![];
                    for w in shell_words::split(args) {
                        if let Some(f) = w.text.strip_prefix("--from=") {
                            st.copies_from.push(f.to_string());
                            from = Some(f.to_string());
                        } else if !w.text.starts_with("--") {
                            paths.push(w.text);
                        }
                    }
                    if paths.len() >= 2 {
                        let dest = paths.pop().unwrap_or_default();
                        st.copies.push(CopySpec {
                            sources: paths,
                            dest,
                            from,
                            line: lg.line,
                        });
                    }
                }
            }
            "WORKDIR" => {
                if let Some(st) = model.stages.last_mut() {
                    st.workdir = Some(args.trim().to_string());
                }
            }
            _ => {}
        }
        if let Some(st) = model.stages.last_mut() {
            st.instructions.push(instr);
        }
    }
    (model, entries)
}

fn parse_from(
    file: &str,
    text: &str,
    lg: &Logical,
    args_off: usize,
    index: usize,
    instr: Instruction,
) -> Stage {
    let words = shell_words::split(&lg.text[args_off..]);
    let positional: Vec<_> = words.iter().filter(|w| !w.text.starts_with("--")).collect();
    let name = if positional.len() >= 3 && positional[1].text.eq_ignore_ascii_case("as") {
        Some(positional[2].text.clone())
    } else {
        None
    };
    let base = match positional.first() {
        Some(w) => Spanned {
            value: w.text.clone(),
            span: span(
                file,
                text,
                lg.phys_range(args_off + w.range.start..args_off + w.range.end),
            ),
        },
        None => Spanned {
            value: String::new(),
            span: span(file, text, lg.range.clone()),
        },
    };
    Stage {
        index,
        name,
        base,
        args: vec![],
        envs: vec![],
        labels: vec![],
        secret_mounts: vec![],
        cmd: None,
        entrypoint: None,
        user: None,
        copies_from: vec![],
        copies: vec![],
        workdir: None,
        instructions: vec![instr],
    }
}

/// JSON exec form (`["a","b"]`) or shell form → words with logical ranges.
fn command_words(args: &str) -> Vec<(String, Range<usize>)> {
    let t = args.trim_start();
    let lead = args.len() - t.len();
    if t.starts_with('[') && t.trim_end().ends_with(']') {
        let mut out = vec![];
        let b = t.as_bytes();
        let mut i = 1;
        while i < b.len() {
            if b[i] != b'"' {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            let mut s = String::new();
            while j < b.len() && b[j] != b'"' {
                if b[j] == b'\\' && j + 1 < b.len() && b[j + 1].is_ascii() {
                    s.push(b[j + 1] as char);
                    j += 2;
                    continue;
                }
                let ch = t[j..].chars().next().unwrap_or(' ');
                s.push(ch);
                j += ch.len_utf8();
            }
            out.push((s, lead + i + 1..lead + j.min(b.len())));
            i = j + 1;
        }
        return out;
    }
    shell_words::split(args)
        .into_iter()
        .skip_while(|w| {
            w.text.starts_with("--mount")
                || w.text.starts_with("--network")
                || w.text.starts_with("--security")
        })
        .map(|w| (w.text, w.inner))
        .collect()
}

fn secret_mounts(args: &str) -> Vec<SecretMount> {
    let mut out = vec![];
    for w in shell_words::split(args) {
        let Some(spec) = w.text.strip_prefix("--mount=") else {
            continue;
        };
        let mut m = SecretMount {
            id: None,
            env: None,
            target: None,
        };
        let mut is_secret = false;
        for kv in spec.split(',') {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            match k {
                "type" => is_secret = v == "secret",
                "id" => m.id = Some(v.to_string()),
                "env" => m.env = Some(v.to_string()),
                "target" | "dst" | "destination" => m.target = Some(v.to_string()),
                _ => {}
            }
        }
        if is_secret {
            out.push(m);
        }
    }
    out
}

/// Parse `KEY=VALUE ...` (or legacy `KEY VALUE...`) assignments in ARG/ENV/LABEL.
fn parse_assignments(
    file: &str,
    text: &str,
    lg: &Logical,
    args_off: usize,
    legacy: bool,
) -> Vec<EnvAssignment> {
    let args = &lg.text[args_off..];
    let mut out = vec![];
    if legacy {
        let name_len = args.find(char::is_whitespace).unwrap_or(args.len());
        let vstart = args[name_len..]
            .find(|c: char| !c.is_whitespace())
            .map(|p| name_len + p)
            .unwrap_or(args.len());
        let value = args[vstart..].trim_end();
        out.push(EnvAssignment {
            name: args[..name_len].to_string(),
            raw: Some(SecretValue::new(value)),
            template: Some(Template::parse(value)),
            key_span: span(file, text, lg.phys_range(args_off..args_off + name_len)),
            value_span: Some(span(
                file,
                text,
                lg.phys_range(args_off + vstart..args_off + vstart + value.len()),
            )),
        });
        return out;
    }
    for w in shell_words::split(args) {
        let raw = &args[w.range.clone()];
        let Some(eq) = raw.find('=') else {
            out.push(EnvAssignment {
                name: w.text.clone(),
                raw: None,
                template: None,
                key_span: span(
                    file,
                    text,
                    lg.phys_range(args_off + w.range.start..args_off + w.range.end),
                ),
                value_span: None,
            });
            continue;
        };
        let name = raw[..eq].trim_matches(['"', '\'']).to_string();
        let value = w
            .text
            .split_once('=')
            .map(|(_, v)| v.to_string())
            .unwrap_or_default();
        let vr = w.range.start + eq + 1..w.range.end;
        let vtext = &args[vr.clone()];
        let (vs, ve) = if vtext.len() >= 2 && (vtext.starts_with('"') || vtext.starts_with('\'')) {
            (vr.start + 1, vr.end - 1)
        } else {
            (vr.start, vr.end)
        };
        out.push(EnvAssignment {
            name,
            raw: Some(SecretValue::new(value.clone())),
            template: Some(Template::parse(&value)),
            key_span: span(
                file,
                text,
                lg.phys_range(args_off + w.range.start..args_off + w.range.start + eq),
            ),
            value_span: Some(span(
                file,
                text,
                lg.phys_range(args_off + vs..args_off + ve),
            )),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const DF: &str = "# syntax=docker/dockerfile:1
ARG BASE=node:22
FROM ${BASE} AS build
ARG NPM_TOKEN=npm_fake_token_123
ENV NODE_AUTH_TOKEN=$NPM_TOKEN \\
    OTHER=\"quoted value\"
RUN --mount=type=secret,id=npm,env=NPM_TOKEN npm ci
RUN <<HEREDOC
echo hello --password inheredoc
HEREDOC

FROM alpine:3.20
ENV ADMIN_PASSWORD letmein
COPY --from=build /app /app
USER app
ENTRYPOINT [\"server\", \"--password\", \"s3cr3t\"]
";

    #[test]
    fn stages_and_assignments() {
        let (m, entries) = parse_dockerfile("Dockerfile", DF);
        assert_eq!(m.global_args.len(), 1);
        assert_eq!(m.stages.len(), 2);
        let build = &m.stages[0];
        assert_eq!(build.name.as_deref(), Some("build"));
        assert_eq!(build.args[0].name, "NPM_TOKEN");
        assert_eq!(build.envs.len(), 2);
        assert_eq!(build.envs[1].raw.as_ref().unwrap().expose(), "quoted value");
        let vs = build.envs[1].value_span.as_ref().unwrap();
        assert_eq!(&DF[vs.byte_range.clone()], "quoted value");
        assert_eq!(vs.line, 6);
        assert_eq!(build.secret_mounts[0].id.as_deref(), Some("npm"));
        let fin = m.final_stage().unwrap();
        assert_eq!(fin.envs[0].name, "ADMIN_PASSWORD");
        assert_eq!(fin.envs[0].raw.as_ref().unwrap().expose(), "letmein");
        assert_eq!(fin.copies_from, vec!["build"]);
        assert_eq!(fin.entrypoint.as_ref().unwrap()[0], "server");
        let pw: Vec<_> = entries.iter().filter(|e| e.key == "--password").collect();
        let last = pw.last().unwrap();
        assert_eq!(
            &DF[last.value_span.as_ref().unwrap().byte_range.clone()],
            "s3cr3t"
        );
        // Heredoc body belongs to the RUN instruction, not a new instruction.
        assert!(
            build
                .instructions
                .iter()
                .all(|i| i.keyword != "ECHO" && i.keyword != "HEREDOC")
        );
    }

    proptest::proptest! {
        #[test]
        fn never_panics(s in "(FROM|ARG|ENV|RUN|LABEL|CMD| |=|\"|'|\\\\|\n|<<EOF|a|b|\\[|\\]|--mount=type=secret,id=x)*") {
            let _ = parse_dockerfile("Dockerfile", &s);
        }
    }
}
