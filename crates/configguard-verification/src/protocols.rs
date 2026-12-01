//! Protocol-level authentication probes for runtime verification. Each probe
//! answers one question: does the service accept this credential (or no
//! credential at all)? Probes only ever connect to sandbox endpoints on the
//! loopback interface.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use base64::Engine as _;
use configguard_domain::SecretValue;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Accepted,
    Rejected,
    /// The service did not ask for credentials at all.
    NoAuthRequired,
    Unknown(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Redis,
    Postgres,
    Http,
}

fn connect(addr: SocketAddr) -> std::io::Result<TcpStream> {
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "probes only target loopback sandbox endpoints",
        ));
    }
    let s = TcpStream::connect_timeout(&addr, TIMEOUT)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    Ok(s)
}

fn read_some(s: &mut TcpStream, max: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; max];
    let n = s.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

/// Identify the protocol spoken on `addr` without sending credentials.
pub fn sniff(addr: SocketAddr) -> Option<Protocol> {
    // PostgreSQL: SSLRequest → single byte 'S' or 'N'.
    if let Ok(mut s) = connect(addr)
        && s.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]).is_ok()
        && let Ok(b) = read_some(&mut s, 8)
        && b.len() == 1
        && (b[0] == b'S' || b[0] == b'N')
    {
        return Some(Protocol::Postgres);
    }
    // Redis: inline PING → "+PONG" or "-NOAUTH ...".
    if let Ok(mut s) = connect(addr)
        && s.write_all(b"PING\r\n").is_ok()
        && let Ok(b) = read_some(&mut s, 128)
    {
        if b.starts_with(b"+PONG")
            || b.starts_with(b"-NOAUTH")
            || b.starts_with(b"-ERR")
            || b.starts_with(b"-WRONGPASS")
        {
            return Some(Protocol::Redis);
        }
        if b.starts_with(b"HTTP/") {
            return Some(Protocol::Http);
        }
    }
    if let Ok(mut s) = connect(addr)
        && s.write_all(b"HEAD / HTTP/1.0\r\n\r\n").is_ok()
        && let Ok(b) = read_some(&mut s, 64)
        && b.starts_with(b"HTTP/")
    {
        return Some(Protocol::Http);
    }
    None
}

/// Redis `AUTH` (password-only, or ACL user when `user` is given).
pub fn redis_auth(
    addr: SocketAddr,
    user: Option<&str>,
    password: Option<&SecretValue>,
) -> AuthOutcome {
    let mut s = match connect(addr) {
        Ok(s) => s,
        Err(e) => return AuthOutcome::Unknown(e.to_string()),
    };
    let cmd = match (user, password) {
        (_, None) => b"*1\r\n$4\r\nPING\r\n".to_vec(),
        (None, Some(p)) => resp(&["AUTH", p.expose()]),
        (Some(u), Some(p)) => resp(&["AUTH", u, p.expose()]),
    };
    if s.write_all(&cmd).is_err() {
        return AuthOutcome::Unknown("write failed".into());
    }
    let reply = read_some(&mut s, 256).unwrap_or_default();
    let text = String::from_utf8_lossy(&reply);
    match (password, text.as_ref()) {
        (None, t) if t.starts_with("+PONG") => AuthOutcome::NoAuthRequired,
        (None, t) if t.starts_with("-NOAUTH") => AuthOutcome::Rejected,
        (Some(_), t) if t.starts_with("+OK") => AuthOutcome::Accepted,
        (Some(_), t) if t.starts_with("-WRONGPASS") || t.starts_with("-ERR invalid password") => {
            AuthOutcome::Rejected
        }
        (Some(_), t)
            if t.contains("without any password configured")
                || t.contains("no password is set") =>
        {
            AuthOutcome::NoAuthRequired
        }
        (_, t) => AuthOutcome::Unknown(t.lines().next().unwrap_or("").chars().take(80).collect()),
    }
}

fn resp(parts: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", parts.len()).into_bytes();
    for p in parts {
        out.extend(format!("${}\r\n", p.len()).into_bytes());
        out.extend(p.as_bytes());
        out.extend(b"\r\n");
    }
    out
}

/// HTTP basic authentication against `path`.
pub fn http_basic(
    addr: SocketAddr,
    path: &str,
    user: &str,
    password: Option<&SecretValue>,
) -> AuthOutcome {
    let mut s = match connect(addr) {
        Ok(s) => s,
        Err(e) => return AuthOutcome::Unknown(e.to_string()),
    };
    let mut req = format!("GET {path} HTTP/1.0\r\nHost: localhost\r\n");
    if let Some(p) = password {
        let token =
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{}", p.expose()));
        req.push_str(&format!("Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    if s.write_all(req.as_bytes()).is_err() {
        return AuthOutcome::Unknown("write failed".into());
    }
    let reply = read_some(&mut s, 64).unwrap_or_default();
    let status = String::from_utf8_lossy(&reply)
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok());
    match (status, password) {
        (Some(401 | 403), _) => AuthOutcome::Rejected,
        (Some(200..=399), None) => AuthOutcome::NoAuthRequired,
        (Some(200..=399), Some(_)) => AuthOutcome::Accepted,
        (s, _) => AuthOutcome::Unknown(format!("HTTP status {s:?}")),
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL (protocol 3.0) with cleartext, MD5 and SCRAM-SHA-256.

fn pg_message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![tag];
    m.extend(((body.len() + 4) as u32).to_be_bytes());
    m.extend(body);
    m
}

fn pg_read(s: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    s.read_exact(&mut head)?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if !(4..=1 << 20).contains(&len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad message length",
        ));
    }
    let mut body = vec![0u8; len - 4];
    s.read_exact(&mut body)?;
    Ok((head[0], body))
}

fn hmac256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("hmac accepts any key");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
    let mut u = hmac256(password, &[salt, &1u32.to_be_bytes()].concat());
    let mut out = u.clone();
    for _ in 1..iterations {
        u = hmac256(password, &u);
        for (o, x) in out.iter_mut().zip(&u) {
            *o ^= x;
        }
    }
    out
}

/// Try to authenticate to PostgreSQL as `user` (database = user).
pub fn postgres_auth(addr: SocketAddr, user: &str, password: Option<&SecretValue>) -> AuthOutcome {
    let mut s = match connect(addr) {
        Ok(s) => s,
        Err(e) => return AuthOutcome::Unknown(e.to_string()),
    };
    let mut startup = vec![];
    startup.extend(196608u32.to_be_bytes());
    for (k, v) in [("user", user), ("database", user)] {
        startup.extend(k.as_bytes());
        startup.push(0);
        startup.extend(v.as_bytes());
        startup.push(0);
    }
    startup.push(0);
    let mut msg = ((startup.len() + 4) as u32).to_be_bytes().to_vec();
    msg.extend(startup);
    if s.write_all(&msg).is_err() {
        return AuthOutcome::Unknown("write failed".into());
    }
    let pw = password.map(|p| p.expose().to_string()).unwrap_or_default();
    let mut scram: Option<(String, String)> = None; // (client_first_bare, client_nonce)
    let mut server_signature: Option<Vec<u8>> = None;
    loop {
        let (tag, body) = match pg_read(&mut s) {
            Ok(x) => x,
            Err(e) => return AuthOutcome::Unknown(e.to_string()),
        };
        match tag {
            b'R' => {
                let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                match code {
                    0 => {
                        return if password.is_some() || scram.is_some() {
                            AuthOutcome::Accepted
                        } else {
                            AuthOutcome::NoAuthRequired
                        };
                    }
                    3 => {
                        if password.is_none() {
                            return AuthOutcome::Rejected;
                        }
                        let mut b = pw.as_bytes().to_vec();
                        b.push(0);
                        let _ = s.write_all(&pg_message(b'p', &b));
                    }
                    5 => {
                        if password.is_none() {
                            return AuthOutcome::Rejected;
                        }
                        let salt = &body[4..8];
                        let inner = hex(&md5(&[pw.as_bytes(), user.as_bytes()].concat()));
                        let outer = hex(&md5(&[inner.as_bytes(), salt].concat()));
                        let mut b = format!("md5{outer}").into_bytes();
                        b.push(0);
                        let _ = s.write_all(&pg_message(b'p', &b));
                    }
                    10 => {
                        if password.is_none() {
                            return AuthOutcome::Rejected;
                        }
                        let mut nonce_bytes = [0u8; 18];
                        if getrandom::fill(&mut nonce_bytes).is_err() {
                            return AuthOutcome::Unknown("rng".into());
                        }
                        let nonce = base64::engine::general_purpose::STANDARD.encode(nonce_bytes);
                        let first_bare = format!("n=,r={nonce}");
                        let first = format!("n,,{first_bare}");
                        let mut b = b"SCRAM-SHA-256\0".to_vec();
                        b.extend((first.len() as u32).to_be_bytes());
                        b.extend(first.as_bytes());
                        let _ = s.write_all(&pg_message(b'p', &b));
                        scram = Some((first_bare, nonce));
                    }
                    11 => {
                        let Some((first_bare, nonce)) = &scram else {
                            return AuthOutcome::Unknown("unexpected SASL".into());
                        };
                        let server_first = String::from_utf8_lossy(&body[4..]).to_string();
                        let mut r = "";
                        let mut salt = "";
                        let mut iters = 0u32;
                        for part in server_first.split(',') {
                            match part.split_once('=') {
                                Some(("r", v)) => r = v,
                                Some(("s", v)) => salt = v,
                                Some(("i", v)) => iters = v.parse().unwrap_or(0),
                                _ => {}
                            }
                        }
                        if !r.starts_with(nonce.as_str()) || iters == 0 || iters > 1_000_000 {
                            return AuthOutcome::Unknown("invalid SCRAM server message".into());
                        }
                        let Ok(salt) = base64::engine::general_purpose::STANDARD.decode(salt)
                        else {
                            return AuthOutcome::Unknown("invalid SCRAM salt".into());
                        };
                        let salted = pbkdf2_sha256(pw.as_bytes(), &salt, iters);
                        let client_key = hmac256(&salted, b"Client Key");
                        let stored_key = Sha256::digest(&client_key);
                        let without_proof = format!("c=biws,r={r}");
                        let auth_message = format!("{first_bare},{server_first},{without_proof}");
                        let client_sig = hmac256(&stored_key, auth_message.as_bytes());
                        let proof: Vec<u8> = client_key
                            .iter()
                            .zip(&client_sig)
                            .map(|(a, b)| a ^ b)
                            .collect();
                        let server_key = hmac256(&salted, b"Server Key");
                        server_signature = Some(hmac256(&server_key, auth_message.as_bytes()));
                        let final_msg = format!(
                            "{without_proof},p={}",
                            base64::engine::general_purpose::STANDARD.encode(proof)
                        );
                        let _ = s.write_all(&pg_message(b'p', final_msg.as_bytes()));
                    }
                    12 => {
                        // Verify the server signature (mutual authentication).
                        let text = String::from_utf8_lossy(&body[4..]).to_string();
                        let v = text
                            .strip_prefix("v=")
                            .and_then(|v| base64::engine::general_purpose::STANDARD.decode(v).ok());
                        if v.is_none() || v != server_signature {
                            return AuthOutcome::Unknown("server signature mismatch".into());
                        }
                    }
                    other => {
                        return AuthOutcome::Unknown(format!("unsupported auth method {other}"));
                    }
                }
            }
            b'E' => {
                let msg = String::from_utf8_lossy(&body);
                // 28P01 invalid_password, 28000 invalid_authorization_specification
                if msg.contains("28P01") || msg.contains("28000") {
                    return AuthOutcome::Rejected;
                }
                // Authenticated but e.g. database missing: credentials were accepted.
                if (scram.is_some() || password.is_some()) && msg.contains("3D000") {
                    return AuthOutcome::Accepted;
                }
                return AuthOutcome::Unknown("server error".into());
            }
            _ => {}
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Minimal MD5 (RFC 1321), only for PostgreSQL's legacy md5 auth.
fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32)
        .collect();
    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend(bit_len.to_le_bytes());
    for chunk in msg.chunks(64) {
        let m: Vec<u32> = chunk
            .chunks(4)
            .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
            .collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f2 = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            hex(&md5(b"The quick brown fox jumps over the lazy dog")),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }

    #[test]
    fn pbkdf2_vector() {
        // RFC 7914 §11 PBKDF2-HMAC-SHA256 test vector (c=1, dkLen=32 prefix).
        let dk = pbkdf2_sha256(b"passwd", b"salt", 1);
        assert_eq!(hex(&dk[..16]), "55ac046e56e3089fec1691c22544b605");
    }

    #[test]
    fn refuses_non_loopback() {
        let addr: SocketAddr = "8.8.8.8:6379".parse().unwrap();
        assert!(matches!(
            redis_auth(addr, None, None),
            AuthOutcome::Unknown(_)
        ));
    }

    #[test]
    fn resp_encoding() {
        assert_eq!(resp(&["AUTH", "pw"]), b"*2\r\n$4\r\nAUTH\r\n$2\r\npw\r\n");
    }
}
