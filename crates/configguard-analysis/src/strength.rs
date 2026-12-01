//! Credential strength analysis: zxcvbn guessability, Shannon entropy,
//! common-password and default-credential dictionaries.

use std::collections::HashSet;
use std::sync::OnceLock;

use configguard_domain::SecretValue;
use serde::Serialize;

use crate::classifier::CredentialKind;

static WEAK: OnceLock<HashSet<String>> = OnceLock::new();
static DEFAULTS: OnceLock<HashSet<String>> = OnceLock::new();

fn load(list: &str) -> HashSet<String> {
    list.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_ascii_lowercase)
        .collect()
}

pub fn is_common_password(v: &str) -> bool {
    WEAK.get_or_init(|| load(include_str!("../rules/credential/weak-passwords.txt")))
        .contains(&v.to_ascii_lowercase())
}

pub fn is_default_credential(v: &str) -> bool {
    DEFAULTS
        .get_or_init(|| load(include_str!("../rules/credential/default-credentials.txt")))
        .contains(&v.to_ascii_lowercase())
}

/// Shannon entropy in bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Strength {
    /// zxcvbn score 0..=4.
    pub score: u8,
    /// log10 of estimated guesses.
    pub guesses_log10: f64,
    pub entropy_bits_per_char: f64,
    pub length: usize,
    /// Redacted human-readable reasons (never contain the value).
    pub reasons: Vec<String>,
}

impl Strength {
    pub fn is_weak(&self) -> bool {
        !self.reasons.is_empty()
    }
}

/// Analyze a credential. Machine credentials (tokens, keys) are judged by
/// length/entropy; human passwords additionally by zxcvbn.
pub fn analyze(value: &SecretValue, kind: CredentialKind, user_inputs: &[&str]) -> Strength {
    let v = value.expose();
    let length = v.chars().count();
    let entropy = shannon_entropy(v);
    let mut reasons = vec![];
    let (score, guesses_log10) = if length <= 128 {
        let est = zxcvbn::zxcvbn(v, user_inputs);
        (u8::from(est.score()), est.guesses_log10())
    } else {
        (4, 40.0)
    };
    if is_common_password(v) {
        reasons.push("appears in common password lists".to_string());
    }
    if user_inputs
        .iter()
        .any(|u| !u.is_empty() && v.eq_ignore_ascii_case(u))
    {
        reasons.push("equals the username or variable name".to_string());
    }
    let min_len = if kind.is_password_like() { 12 } else { 20 };
    if length < min_len {
        reasons.push(format!("only {length} characters (minimum {min_len})"));
    }
    if kind.is_password_like() && score <= 2 {
        reasons.push(format!("guessable (zxcvbn score {score}/4)"));
    }
    if !kind.is_password_like() && length >= 8 && entropy < 3.0 {
        reasons.push(format!("low entropy ({entropy:.1} bits/char)"));
    }
    Strength {
        score,
        guesses_log10,
        entropy_bits_per_char: entropy,
        length,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_and_strong() {
        let w = analyze(&SecretValue::new("admin123"), CredentialKind::Password, &[]);
        assert!(w.is_weak());
        assert!(w.reasons.iter().any(|r| r.contains("common")));
        let s = analyze(
            &SecretValue::new("q7#Vx9!mT2$kLp4@Zr8&"),
            CredentialKind::Password,
            &[],
        );
        assert!(!s.is_weak(), "{:?}", s.reasons);
        let tok = analyze(
            &SecretValue::new("aaaaaaaaaaaaaaaaaaaaaaaa"),
            CredentialKind::Token,
            &[],
        );
        assert!(tok.is_weak());
        let same = analyze(
            &SecretValue::new("dbadminuser42"),
            CredentialKind::Password,
            &["dbadminuser42"],
        );
        assert!(same.reasons.iter().any(|r| r.contains("username")));
    }

    #[test]
    fn reasons_never_contain_value() {
        let v = "letmein";
        let s = analyze(&SecretValue::new(v), CredentialKind::Password, &[]);
        assert!(s.reasons.iter().all(|r| !r.contains(v)));
    }

    #[test]
    fn dictionaries() {
        assert!(is_default_credential("Changeme"));
        assert!(is_common_password("qwerty123"));
        assert!((shannon_entropy("aaaa") - 0.0).abs() < 1e-9);
        assert!(shannon_entropy("abcd") > 1.9);
    }
}
