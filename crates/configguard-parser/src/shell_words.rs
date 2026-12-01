//! Minimal POSIX-shell-like word splitting with source ranges. Not a full shell
//! parser: enough to locate `--flag value` pairs and `KEY=VALUE` words.

use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    /// Unquoted text.
    pub text: String,
    /// Byte range of the raw word in the input.
    pub range: Range<usize>,
    /// Byte range of the unquoted content (best effort; excludes surrounding quotes).
    pub inner: Range<usize>,
}

fn is_operator(b: u8) -> bool {
    matches!(b, b';' | b'|' | b'&')
}

pub fn split(input: &str) -> Vec<Word> {
    let b = input.as_bytes();
    let mut words = vec![];
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        if is_operator(b[i]) || matches!(b[i], b'(' | b')' | b'<' | b'>') {
            i += 1;
            continue;
        }
        let start = i;
        let mut text = String::new();
        let mut inner_start = None;
        let mut inner_end = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !is_operator(b[i]) {
            match b[i] {
                b'\'' => {
                    let close = input[i + 1..]
                        .find('\'')
                        .map(|p| i + 1 + p)
                        .unwrap_or(b.len());
                    inner_start.get_or_insert(i + 1);
                    text.push_str(&input[i + 1..close]);
                    inner_end = close;
                    i = (close + 1).min(b.len());
                }
                b'"' => {
                    let mut j = i + 1;
                    inner_start.get_or_insert(j);
                    while j < b.len() && b[j] != b'"' {
                        if b[j] == b'\\'
                            && j + 1 < b.len()
                            && matches!(b[j + 1], b'"' | b'\\' | b'$' | b'`')
                        {
                            text.push(b[j + 1] as char);
                            j += 2;
                            continue;
                        }
                        let ch = input[j..].chars().next().unwrap_or(' ');
                        text.push(ch);
                        j += ch.len_utf8();
                    }
                    inner_end = j.min(b.len());
                    i = (j + 1).min(b.len());
                }
                b'\\' if i + 1 < b.len() && b[i + 1].is_ascii() => {
                    inner_start.get_or_insert(i);
                    text.push(b[i + 1] as char);
                    i += 2;
                    inner_end = i;
                }
                _ => {
                    inner_start.get_or_insert(i);
                    let ch = input[i..].chars().next().unwrap_or(' ');
                    text.push(ch);
                    i += ch.len_utf8();
                    inner_end = i;
                }
            }
        }
        let is = inner_start.unwrap_or(start);
        words.push(Word {
            text,
            range: start..i,
            inner: is..inner_end.max(is),
        });
    }
    words
}

/// A `--flag value` / `--flag=value` / `-p value` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlagPair {
    pub flag: String,
    pub flag_range: Range<usize>,
    pub value: String,
    pub value_range: Range<usize>,
}

/// Extract flag/value pairs from already-split arguments.
/// `args` items are (text, value range in source).
pub fn flag_pairs(args: &[(String, Range<usize>)]) -> Vec<FlagPair> {
    let mut out = vec![];
    let mut i = 0;
    while i < args.len() {
        let (a, r) = &args[i];
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("---") {
            if let Some((flag, value)) = a.split_once('=') {
                let off = r.start + flag.len() + 1;
                out.push(FlagPair {
                    flag: flag.to_string(),
                    flag_range: r.start..r.start + flag.len(),
                    value: value.to_string(),
                    value_range: off.min(r.end)..r.end,
                });
            } else if let Some((v, vr)) = args.get(i + 1)
                && !v.starts_with('-')
            {
                out.push(FlagPair {
                    flag: a.clone(),
                    flag_range: r.clone(),
                    value: v.clone(),
                    value_range: vr.clone(),
                });
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_with_quotes() {
        let s = r#"redis-server --requirepass "p@ss word" --port=6379 'x y'"#;
        let w = split(s);
        let texts: Vec<_> = w.iter().map(|w| w.text.as_str()).collect();
        assert_eq!(
            texts,
            vec![
                "redis-server",
                "--requirepass",
                "p@ss word",
                "--port=6379",
                "x y"
            ]
        );
        assert_eq!(&s[w[2].inner.clone()], "p@ss word");
    }

    #[test]
    fn pairs() {
        let s = "srv --password hunter2 -v --token=abc";
        let words = split(s);
        let args: Vec<_> = words
            .iter()
            .map(|w| (w.text.clone(), w.inner.clone()))
            .collect();
        let p = flag_pairs(&args);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].flag, "--password");
        assert_eq!(&s[p[0].value_range.clone()], "hunter2");
        assert_eq!(p[1].flag, "--token");
        assert_eq!(&s[p[1].value_range.clone()], "abc");
    }

    proptest::proptest! {
        #[test]
        fn never_panics(s in ".{0,200}") {
            let w = split(&s);
            let args: Vec<_> = w.iter().map(|w| (w.text.clone(), w.inner.clone())).collect();
            let _ = flag_pairs(&args);
        }
    }
}
