//! Entrypoint shell analysis (tree-sitter-bash) with simple constant
//! propagation. Extracts *facts* about how environment variables are consumed:
//! references, fallbacks, required variables, exports, `*_FILE` reads,
//! process-argument leaks, stdin usage, auth toggles and init-only blocks.
//!
//! No image-specific knowledge is used.

use std::collections::{BTreeMap, BTreeSet};

use configguard_domain::SecretValue;
use configguard_parser::{Segment, Template, VarOp};
use tree_sitter::{Node, Parser};

/// Flags that disable authentication when passed to a server binary.
const AUTH_DISABLING_FLAGS: &[&str] = &[
    "--no-auth",
    "--noauth",
    "--disable-auth",
    "--skip-auth",
    "--auth=false",
    "--auth=none",
    "--insecure",
    "--allow-anonymous",
    "--anonymous",
    "--skip-grant-tables",
    "--protected-mode=no",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fallback {
    pub var: String,
    pub default: SecretValue,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthToggle {
    pub var: String,
    /// Default used when the variable is unset (from `${VAR:-default}`), if any.
    pub default: Option<String>,
    /// Value for which authentication is disabled.
    pub disabled_when: String,
    pub flag: String,
    pub line: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellFacts {
    /// Environment variables referenced (directly or through local aliases), with first line.
    pub references: BTreeMap<String, u32>,
    pub fallbacks: Vec<Fallback>,
    pub required: BTreeSet<String>,
    pub exports: BTreeSet<String>,
    /// secret variable → variable naming the file it is read from (`X` ← `cat "$X_FILE"`).
    pub file_reads: BTreeMap<String, String>,
    /// variable → flag it is passed with on a command line.
    pub arg_leaks: BTreeMap<String, (String, u32)>,
    /// Variables only passed via stdin/heredoc.
    pub stdin_uses: BTreeSet<String>,
    pub toggles: Vec<AuthToggle>,
    /// Variables used only inside first-initialization blocks.
    pub init_only: BTreeSet<String>,
    /// Programs executed via `exec`.
    pub execs: Vec<String>,
    /// Other scripts sourced or executed (paths as written).
    pub sourced: Vec<String>,
    /// Whether the script ends by exec'ing `"$@"` (passes control to CMD).
    pub execs_args: bool,
    /// Variables assigned in the script only from *other* variables (script locals, not inputs).
    pub locals: BTreeSet<String>,
    pub parse_errors: bool,
}

impl ShellFacts {
    pub fn merge(&mut self, other: ShellFacts) {
        for (k, v) in other.references {
            self.references.entry(k).or_insert(v);
        }
        self.fallbacks.extend(other.fallbacks);
        self.required.extend(other.required);
        self.exports.extend(other.exports);
        self.file_reads.extend(other.file_reads);
        for (k, v) in other.arg_leaks {
            self.arg_leaks.entry(k).or_insert(v);
        }
        self.stdin_uses.extend(other.stdin_uses);
        self.toggles.extend(other.toggles);
        self.init_only.extend(other.init_only);
        self.execs.extend(other.execs);
        self.sourced.extend(other.sourced);
        self.execs_args |= other.execs_args;
        self.locals.extend(other.locals);
        self.parse_errors |= other.parse_errors;
    }
}

/// Names that look like environment variables (not loop counters like `i`).
fn is_env_name(name: &str) -> bool {
    name.len() >= 2
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
}

/// Generic file/text utilities whose arguments are paths or data, not credentials on a server command line.
fn is_file_utility(cmd: &str) -> bool {
    let base = cmd.rsplit('/').next().unwrap_or(cmd);
    matches!(
        base,
        "echo"
            | "printf"
            | "test"
            | "["
            | "[["
            | ":"
            | "cat"
            | "export"
            | "rm"
            | "cp"
            | "mv"
            | "chmod"
            | "chown"
            | "mkdir"
            | "touch"
            | "ln"
            | "sed"
            | "grep"
            | "awk"
            | "cd"
            | "ls"
            | "unset"
            | "local"
            | "read"
            | "sort"
            | "head"
            | "tail"
            | "find"
            | "install"
            | "stat"
            | "wc"
            | "tee"
            | "basename"
            | "dirname"
            | "readlink"
            | "realpath"
            | "envsubst"
            | "eval"
            | "set"
            | "shift"
            | "true"
            | "false"
            | "exit"
            | "return"
    )
}

fn credential_flag(flag: &str) -> bool {
    let f = flag.trim_start_matches('-').to_ascii_lowercase();
    ["pass", "pwd", "secret", "token", "key", "auth", "cred"]
        .iter()
        .any(|w| f.contains(w))
}

struct Walker<'s> {
    src: &'s str,
    facts: ShellFacts,
    /// local variable → environment variables it was derived from
    aliases: BTreeMap<String, BTreeSet<String>>,
    /// Variables referenced outside init-only blocks.
    used_outside_init: BTreeSet<String>,
    used_inside_init: BTreeSet<String>,
    /// name → union of variables its assignments were computed from
    assigned_from: BTreeMap<String, BTreeSet<String>>,
}

impl<'s> Walker<'s> {
    fn text(&self, n: Node) -> &'s str {
        n.utf8_text(self.src.as_bytes()).unwrap_or("")
    }

    fn line(n: Node) -> u32 {
        n.start_position().row as u32 + 1
    }

    /// Resolve a variable to the environment variables it represents.
    fn resolve(&self, name: &str) -> BTreeSet<String> {
        match self.aliases.get(name) {
            Some(src) if !src.is_empty() => src.clone(),
            _ if is_env_name(name) => [name.to_string()].into(),
            _ => BTreeSet::new(),
        }
    }

    /// Parse an expansion node's text with the interpolation template parser.
    fn expansion_vars(&mut self, n: Node, in_init: bool) -> BTreeSet<String> {
        let text = self.text(n);
        let t = Template::parse(text);
        let mut out = BTreeSet::new();
        for seg in &t.segments {
            let Segment::Var(v) = seg else { continue };
            let resolved = self.resolve(&v.name);
            for r in &resolved {
                self.facts
                    .references
                    .entry(r.clone())
                    .or_insert(Self::line(n));
                if in_init {
                    self.used_inside_init.insert(r.clone());
                } else {
                    self.used_outside_init.insert(r.clone());
                }
            }
            match v.op {
                VarOp::Default { .. } => {
                    if let Some(d) = v.arg.as_ref().and_then(Template::literal)
                        && is_env_name(&v.name)
                    {
                        self.facts.fallbacks.push(Fallback {
                            var: v.name.clone(),
                            default: d,
                            line: Self::line(n),
                        });
                    }
                }
                VarOp::Required { .. } => {
                    self.facts.required.extend(resolved.iter().cloned());
                }
                _ => {}
            }
            out.extend(resolved);
        }
        out
    }

    /// All environment variables referenced anywhere under `n`.
    fn vars_under(&mut self, n: Node, in_init: bool) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if matches!(n.kind(), "expansion" | "simple_expansion") {
            return self.expansion_vars(n, in_init);
        }
        let mut c = n.walk();
        for child in n.children(&mut c) {
            out.extend(self.vars_under(child, in_init));
        }
        out
    }

    fn walk(&mut self, n: Node, in_init: bool) {
        if n.is_error() || n.is_missing() {
            self.facts.parse_errors = true;
        }
        match n.kind() {
            "variable_assignment" => self.assignment(n, in_init),
            "declaration_command" => self.declaration(n, in_init),
            "command" => self.command(n, in_init),
            "redirected_statement" => self.redirected(n, in_init),
            "if_statement" => self.if_statement(n, in_init),
            "expansion" | "simple_expansion" => {
                self.expansion_vars(n, in_init);
            }
            _ => {
                let mut c = n.walk();
                let children: Vec<Node> = n.children(&mut c).collect();
                for child in children {
                    self.walk(child, in_init);
                }
            }
        }
    }

    fn assignment(&mut self, n: Node, in_init: bool) {
        let name = n
            .child_by_field_name("name")
            .map(|x| self.text(x).to_string())
            .unwrap_or_default();
        let Some(value) = n.child_by_field_name("value") else {
            return;
        };
        let sources = self.vars_under(value, in_init);
        // `X="$(cat "$X_FILE")"` → file-based secret support.
        let vtext = self.text(value);
        if vtext.contains("cat ") || vtext.contains("$(<") || vtext.contains("< ") {
            for s in &sources {
                if s.ends_with("_FILE") || s.ends_with("_PATH") {
                    let target = if is_env_name(&name) {
                        name.clone()
                    } else {
                        s.trim_end_matches("_FILE").to_string()
                    };
                    self.facts.file_reads.insert(target, s.clone());
                }
            }
        }
        if !name.is_empty() {
            self.assigned_from
                .entry(name.clone())
                .or_default()
                .extend(sources.iter().cloned());
            // Locals that alias environment variables; env-style names keep their own identity too.
            let mut set = sources.clone();
            if is_env_name(&name) {
                set.insert(name.clone());
            }
            self.aliases.insert(name, set);
        }
    }

    fn declaration(&mut self, n: Node, in_init: bool) {
        let keyword = n.child(0).map(|k| self.text(k)).unwrap_or("");
        let mut c = n.walk();
        let children: Vec<Node> = n.children(&mut c).collect();
        for child in children {
            match child.kind() {
                "variable_assignment" => {
                    self.assignment(child, in_init);
                    if keyword == "export"
                        && let Some(nm) = child.child_by_field_name("name")
                    {
                        let name = self.text(nm).to_string();
                        self.facts.exports.insert(name.clone());
                        self.facts
                            .references
                            .entry(name.clone())
                            .or_insert(Self::line(child));
                        self.used_outside_init.insert(name);
                    }
                }
                "variable_name" | "word" if keyword == "export" => {
                    let name = self.text(child).to_string();
                    if is_env_name(&name) {
                        self.facts.exports.insert(name.clone());
                        self.facts
                            .references
                            .entry(name.clone())
                            .or_insert(Self::line(child));
                        self.used_outside_init.insert(name);
                    }
                }
                _ => self.walk(child, in_init),
            }
        }
    }

    fn command(&mut self, n: Node, in_init: bool) {
        let name = n
            .child_by_field_name("name")
            .map(|x| self.text(x).to_string())
            .unwrap_or_default();
        let mut c = n.walk();
        let args: Vec<Node> = n.children_by_field_name("argument", &mut c).collect();
        let arg_texts: Vec<String> = args
            .iter()
            .map(|a| self.text(*a).trim_matches(['"', '\'']).to_string())
            .collect();

        match name.as_str() {
            "." | "source" => {
                if let Some(p) = arg_texts.first() {
                    self.facts.sourced.push(p.clone());
                }
            }
            "exec" => {
                if let Some(p) = arg_texts.first() {
                    if p == "$@" {
                        self.facts.execs_args = true;
                    } else {
                        self.facts.execs.push(p.clone());
                        if p.ends_with(".sh") {
                            self.facts.sourced.push(p.clone());
                        }
                    }
                }
            }
            n if n.ends_with(".sh") => self.facts.sourced.push(n.to_string()),
            _ => {}
        }
        if arg_texts.iter().any(|a| a == "$@") && name == "exec" {
            self.facts.execs_args = true;
        }

        // Command-line arguments: `--flag "$VAR"` or `--flag=$VAR`.
        let skip_first = name == "exec";
        let mut prev_flag: Option<String> = None;
        for (i, a) in args.iter().enumerate() {
            let vars = self.vars_under(*a, in_init);
            let text = &arg_texts[i];
            if skip_first && i == 0 {
                prev_flag = None;
                continue;
            }
            if !vars.is_empty() && !is_file_utility(&name) {
                let flag = if text.starts_with('-') && text.contains('=') {
                    text.split('=').next().map(str::to_string)
                } else {
                    prev_flag.clone()
                };
                // Short boolean flags (`-f`, `-r`) of generic tools take paths, not secrets.
                let flag = flag.filter(|f| f.starts_with("--") || credential_flag(f));
                if let Some(flag) = flag {
                    for v in vars {
                        self.facts
                            .arg_leaks
                            .entry(v)
                            .or_insert((flag.clone(), Self::line(*a)));
                    }
                }
            }
            prev_flag = (text.starts_with('-') && !text.contains('=')).then(|| text.clone());
        }
        // Visit nested structures (command substitutions etc.) for references.
        let mut c2 = n.walk();
        let children: Vec<Node> = n.children(&mut c2).collect();
        for child in children {
            if child.kind() == "command_name" {
                continue;
            }
            if child.kind() == "command_substitution" || child.kind() == "string" {
                self.walk(child, in_init);
            }
        }
    }

    fn redirected(&mut self, n: Node, in_init: bool) {
        let mut c = n.walk();
        let children: Vec<Node> = n.children(&mut c).collect();
        for child in children {
            if child.kind() == "heredoc_redirect" || child.kind() == "herestring_redirect" {
                let vars = self.vars_under(child, in_init);
                self.facts.stdin_uses.extend(vars);
            } else {
                self.walk(child, in_init);
            }
        }
    }

    fn if_statement(&mut self, n: Node, in_init: bool) {
        let Some(cond) = n.child_by_field_name("condition") else {
            let mut c = n.walk();
            let children: Vec<Node> = n.children(&mut c).collect();
            for child in children {
                self.walk(child, in_init);
            }
            return;
        };
        let cond_text = self.text(cond).to_string();
        // First-initialization block: `if [ ! -s "$DATA/..." ]` / `[ -z "$(ls -A ...)" ]`.
        let is_init = cond_text.contains("! -s")
            || cond_text.contains("! -f")
            || cond_text.contains("! -e")
            || cond_text.contains("! -d")
            || cond_text.contains("-z \"$(ls");
        self.walk(cond, in_init);

        // Auth toggle: `[ "${T:-d}" = "L" ]` and the then-branch disables auth.
        let toggle = self.toggle_condition(cond);
        let mut c = n.walk();
        let children: Vec<Node> = n.children(&mut c).collect();
        for child in children {
            if child.id() == cond.id() {
                continue;
            }
            let branch_is_then = !matches!(child.kind(), "elif_clause" | "else_clause");
            if branch_is_then
                && let Some((var, default, lit)) = &toggle
                && let Some(flag) = self.find_auth_flag(child)
            {
                self.facts.toggles.push(AuthToggle {
                    var: var.clone(),
                    default: default.clone(),
                    disabled_when: lit.clone(),
                    flag,
                    line: Self::line(child),
                });
            }
            self.walk(child, in_init || (is_init && branch_is_then));
        }
    }

    fn toggle_condition(&self, cond: Node) -> Option<(String, Option<String>, String)> {
        let mut stack = vec![cond];
        while let Some(n) = stack.pop() {
            if n.kind() == "binary_expression" {
                let left = n.child_by_field_name("left")?;
                let right = n.child_by_field_name("right")?;
                let op = {
                    let mut c = n.walk();
                    n.children(&mut c)
                        .find(|x| !x.is_named())
                        .map(|x| self.text(x).to_string())
                        .unwrap_or_default()
                };
                if op != "=" && op != "==" {
                    return None;
                }
                let (var_side, lit_side) = if self.text(left).contains('$') {
                    (left, right)
                } else {
                    (right, left)
                };
                let t = Template::parse(self.text(var_side).trim_matches('"'));
                let Some(Segment::Var(v)) = t.segments.first() else {
                    return None;
                };
                let default = match v.op {
                    VarOp::Default { .. } => v
                        .arg
                        .as_ref()
                        .and_then(Template::literal)
                        .map(|d| d.expose().to_string()),
                    _ => None,
                };
                let lit = self.text(lit_side).trim_matches(['"', '\'']).to_string();
                return Some((v.name.clone(), default, lit));
            }
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
        }
        None
    }

    fn find_auth_flag(&self, n: Node) -> Option<String> {
        let text = self.text(n).to_ascii_lowercase();
        AUTH_DISABLING_FLAGS
            .iter()
            .find(|f| text.contains(*f))
            .map(|f| f.to_string())
    }
}

/// Analyze one shell script.
pub fn analyze_script(src: &str) -> ShellFacts {
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .is_err()
    {
        return ShellFacts {
            parse_errors: true,
            ..Default::default()
        };
    }
    let Some(tree) = parser.parse(src, None) else {
        return ShellFacts {
            parse_errors: true,
            ..Default::default()
        };
    };
    let mut w = Walker {
        src,
        facts: ShellFacts::default(),
        aliases: BTreeMap::new(),
        used_outside_init: BTreeSet::new(),
        used_inside_init: BTreeSet::new(),
        assigned_from: BTreeMap::new(),
    };
    w.walk(tree.root_node(), false);
    // Stdin-only: referenced in heredocs but never as arguments.
    let leaks: BTreeSet<String> = w.facts.arg_leaks.keys().cloned().collect();
    w.facts.stdin_uses.retain(|v| !leaks.contains(v));
    w.facts.locals = w
        .assigned_from
        .iter()
        .filter(|(name, src)| !src.is_empty() && !src.contains(*name))
        .map(|(name, _)| name.clone())
        .collect();
    w.facts.init_only = w
        .used_inside_init
        .difference(&w.used_outside_init)
        .cloned()
        .collect();
    w.facts
}

/// Whether text looks like a shell script.
pub fn is_shell_script(path: &str, content: &str) -> bool {
    path.ends_with(".sh")
        || content.starts_with("#!/bin/sh")
        || content.starts_with("#!/bin/bash")
        || content.starts_with("#!/usr/bin/env sh")
        || content.starts_with("#!/usr/bin/env bash")
        || content.starts_with("#!/bin/ash")
        || content.starts_with("#!/bin/dash")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_and_stdin() {
        let f = analyze_script(
            "#!/bin/sh\nPASS=\"${APP_PASSWORD:-changeme}\"\nexec /usr/bin/svc --user \"${APP_USER:-root}\" --password-stdin <<EOF\n$PASS\nEOF\n",
        );
        assert!(f.references.contains_key("APP_PASSWORD"));
        assert_eq!(
            f.fallbacks
                .iter()
                .find(|x| x.var == "APP_PASSWORD")
                .unwrap()
                .default
                .expose(),
            "changeme"
        );
        assert!(f.stdin_uses.contains("APP_PASSWORD"));
        assert!(!f.arg_leaks.contains_key("APP_PASSWORD"));
        assert_eq!(
            f.arg_leaks.get("APP_USER").map(|x| x.0.as_str()),
            Some("--user")
        );
        assert_eq!(f.execs, vec!["/usr/bin/svc"]);
        assert!(f.locals.contains("PASS"));
    }

    #[test]
    fn required_export_and_file() {
        let f = analyze_script(
            "#!/bin/sh\n: \"${DB_PASS:?required}\"\nif [ -n \"${TOKEN_FILE:-}\" ]; then TOKEN=\"$(cat \"$TOKEN_FILE\")\"; fi\nexport TOKEN=\"${TOKEN:-}\"\nexport DB_PASS\nexec \"$@\"\n",
        );
        assert!(f.required.contains("DB_PASS"));
        assert!(f.exports.contains("TOKEN") && f.exports.contains("DB_PASS"));
        assert_eq!(
            f.file_reads.get("TOKEN").map(String::as_str),
            Some("TOKEN_FILE")
        );
        assert!(f.execs_args);
        assert!(
            !f.locals.contains("TOKEN"),
            "TOKEN is re-exported from itself: an input"
        );
    }

    #[test]
    fn auth_toggle_and_arg_leak() {
        let f = analyze_script(
            "#!/bin/sh\nif [ \"${X_AUTH_ENABLED:-false}\" = \"false\" ]; then\n  exec /usr/bin/d --no-auth\nfi\nexec /usr/bin/d --password \"$X_KEY\"\n",
        );
        let t = &f.toggles[0];
        assert_eq!(t.var, "X_AUTH_ENABLED");
        assert_eq!(t.default.as_deref(), Some("false"));
        assert_eq!(t.disabled_when, "false");
        assert_eq!(
            f.arg_leaks.get("X_KEY").map(|x| x.0.as_str()),
            Some("--password")
        );
    }

    #[test]
    fn init_only_and_sourcing() {
        let f = analyze_script(
            "#!/bin/bash\n. /usr/local/lib/common.sh\nif [ ! -s \"$DATA/VERSION\" ]; then\n  init-db --admin-pass \"$ADMIN_PASSWORD\"\nfi\nexec server\n",
        );
        assert!(f.init_only.contains("ADMIN_PASSWORD"));
        assert!(!f.init_only.contains("DATA"));
        assert_eq!(f.sourced, vec!["/usr/local/lib/common.sh"]);
    }

    #[test]
    fn file_utilities_are_not_leaks() {
        let f = analyze_script(
            "#!/bin/sh\nrm -f \"$NSS_WRAPPER_PASSWD\"\ncp -r \"$SECRET_DIR\" /tmp\nexec server --token \"$API_TOKEN\"\n",
        );
        assert!(!f.arg_leaks.contains_key("NSS_WRAPPER_PASSWD"));
        assert!(!f.arg_leaks.contains_key("SECRET_DIR"));
        assert_eq!(
            f.arg_leaks.get("API_TOKEN").map(|x| x.0.as_str()),
            Some("--token")
        );
    }

    #[test]
    fn garbage_does_not_panic() {
        let f = analyze_script("if [ ; then ${ fi ((( '");
        assert!(f.parse_errors);
    }
}
