//! CSPRNG secret generation (OS randomness via `getrandom`), unbiased.

use configguard_domain::SecretValue;
use zeroize::Zeroize;

use crate::plan::Charset;

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const HEX: &[u8] = b"0123456789abcdef";

#[derive(Debug, thiserror::Error)]
#[error("operating system random number generator failed")]
pub struct RngError;

/// Generate a secret of `length` characters from `charset` using rejection sampling.
pub fn generate(length: usize, charset: Charset) -> Result<SecretValue, RngError> {
    let alphabet = match charset {
        Charset::Alphanumeric => ALNUM,
        Charset::Hex => HEX,
    };
    let n = alphabet.len() as u16;
    // Largest multiple of n below 256 to avoid modulo bias.
    let limit: u16 = 256 / n * n;
    let mut out = String::with_capacity(length);
    let mut buf = [0u8; 64];
    while out.len() < length {
        getrandom::fill(&mut buf).map_err(|_| RngError)?;
        for b in buf.iter().copied() {
            if u16::from(b) < limit && out.len() < length {
                out.push(alphabet[(b as u16 % n) as usize] as char);
            }
        }
    }
    buf.zeroize();
    let v = SecretValue::new(out.clone());
    out.zeroize();
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_charset_uniqueness() {
        let a = generate(32, Charset::Alphanumeric).unwrap();
        let b = generate(32, Charset::Alphanumeric).unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.expose().chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(!a.ct_eq(&b));
        let h = generate(64, Charset::Hex).unwrap();
        assert!(h.expose().chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn roughly_uniform() {
        let s = generate(62_000, Charset::Alphanumeric).unwrap();
        let mut counts = [0usize; 128];
        for c in s.expose().bytes() {
            counts[c as usize] += 1;
        }
        for c in ALNUM {
            let n = counts[*c as usize];
            assert!(
                (700..1300).contains(&n),
                "{} appeared {n} times",
                *c as char
            );
        }
    }
}
