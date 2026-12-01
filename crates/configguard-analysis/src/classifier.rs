//! Credential classification by key semantics and value shape. Image-agnostic:
//! no service or image names are used.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Password,
    Token,
    ApiKey,
    PrivateKey,
    SigningKey,
    EncryptionKey,
    ClientSecret,
    GenericSecret,
}

impl CredentialKind {
    /// Human-chosen secrets (passwords) vs. machine-generated material.
    pub fn is_password_like(self) -> bool {
        matches!(
            self,
            CredentialKind::Password | CredentialKind::GenericSecret
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            CredentialKind::Password => "password",
            CredentialKind::Token => "token",
            CredentialKind::ApiKey => "API key",
            CredentialKind::PrivateKey => "private key",
            CredentialKind::SigningKey => "signing key",
            CredentialKind::EncryptionKey => "encryption key",
            CredentialKind::ClientSecret => "client secret",
            CredentialKind::GenericSecret => "secret",
        }
    }
}

/// Split a key into lowercase words: `DB_PASSWORD` → [db, password],
/// `apiKey` → [api, key], `--requirepass` → [requirepass].
pub fn words(key: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in key.chars() {
        if !c.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Words that mean the key holds metadata *about* a secret, not the secret itself.
const NON_SECRET_SUFFIXES: &[&str] = &[
    "file",
    "path",
    "dir",
    "env",
    "name",
    "names",
    "id",
    "ids",
    "length",
    "len",
    "min",
    "max",
    "ttl",
    "expiry",
    "expires",
    "expiration",
    "timeout",
    "policy",
    "header",
    "enabled",
    "enable",
    "disabled",
    "required",
    "type",
    "method",
    "url",
    "uri",
    "endpoint",
    "host",
    "port",
    "algorithm",
    "algo",
    "format",
    "version",
    "rotation",
    "count",
    "hint",
    "prompt",
    "label",
    "field",
    "param",
    "var",
    "variable",
    "mode",
    "provider",
    "location",
    "ref",
    "arn",
    "store",
];

/// Classify a configuration key as a credential, or `None` if not credential-like.
pub fn classify_key(key: &str) -> Option<CredentialKind> {
    let w = words(key);
    let last = w.last()?.as_str();
    if NON_SECRET_SUFFIXES.contains(&last) {
        return None;
    }
    // Behaviour switches about a secret (`MYSQL_ALLOW_EMPTY_PASSWORD`,
    // `MYSQL_RANDOM_ROOT_PASSWORD`) hold booleans, not credentials.
    if w.iter().any(|x| {
        matches!(
            x.as_str(),
            "allow" | "random" | "generate" | "skip" | "enable" | "disable"
        )
    }) {
        return None;
    }
    let joined = w.join("_");
    let has = |s: &str| w.iter().any(|x| x == s);
    let contains = |s: &str| joined.contains(s);

    if contains("private_key") || has("privatekey") || joined.ends_with("_pem") || has("pkcs8") {
        return Some(CredentialKind::PrivateKey);
    }
    if contains("client_secret") || has("clientsecret") {
        return Some(CredentialKind::ClientSecret);
    }
    if (has("signing") || has("jwt") || has("hmac")) && (has("key") || has("secret"))
        || contains("jwt_secret")
    {
        return Some(CredentialKind::SigningKey);
    }
    if (has("encryption") || has("encrypt") || has("cipher") || has("master") || has("aes"))
        && has("key")
    {
        return Some(CredentialKind::EncryptionKey);
    }
    if (has("auth") || has("authentication")) && (last == "key" || last == "secret") {
        return Some(CredentialKind::GenericSecret);
    }
    if has("apikey")
        || contains("api_key")
        || (has("access") && has("key"))
        || contains("secret_key")
        || has("secretkey")
    {
        return Some(CredentialKind::ApiKey);
    }
    if w.iter().any(|x| {
        matches!(
            x.as_str(),
            "password" | "passwd" | "pwd" | "pass" | "passphrase" | "requirepass" | "masterauth"
        ) || x.ends_with("password")
            || x.ends_with("passwd")
    }) {
        return Some(CredentialKind::Password);
    }
    if w.iter()
        .any(|x| matches!(x.as_str(), "token" | "pat" | "bearer") || x.ends_with("token"))
    {
        return Some(CredentialKind::Token);
    }
    if w.iter().any(|x| {
        matches!(
            x.as_str(),
            "secret" | "secrets" | "credential" | "credentials" | "auth"
        ) || x.ends_with("secret")
    }) {
        // `auth` alone is ambiguous (e.g. AUTH=true); only when it is the final word.
        if last == "auth"
            || has("secret")
            || has("secrets")
            || has("credential")
            || has("credentials")
            || last.ends_with("secret")
        {
            return Some(CredentialKind::GenericSecret);
        }
    }
    None
}

/// Whether a value is a reference to a secret rather than the secret itself.
pub fn is_reference(value: &str) -> bool {
    let v = value.trim();
    v.contains("${{")
        || v.starts_with("$(")
        || v.starts_with("/run/secrets/")
        || v.starts_with("vault:")
        || v.starts_with("arn:aws:secretsmanager:")
        || v.starts_with("arn:aws:ssm:")
        || v.starts_with("sm://")
        || v.starts_with("projects/") && v.contains("/secrets/")
        || v.starts_with("akv://")
        || v.starts_with("op://")
        || v.starts_with("secretref:")
        || v.starts_with("ENC[")
}

/// Obvious placeholders that are not real credentials.
pub fn is_placeholder(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    if v.is_empty() {
        return false;
    }
    if (v.starts_with('<') && v.ends_with('>'))
        || (v.starts_with('{') && v.ends_with('}') && !v.starts_with("${"))
    {
        return true;
    }
    if v.chars()
        .all(|c| c == '*' || c == 'x' || c == '.' || c == '-' || c == '_')
    {
        return true;
    }
    const PH: &[&str] = &[
        "your_password",
        "your-password",
        "yourpassword",
        "your_secret",
        "your-secret",
        "your_token",
        "your-token",
        "your_api_key",
        "your-api-key",
        "replace_me",
        "replace-me",
        "replaceme",
        "todo",
        "tbd",
        "fixme",
        "placeholder",
        "redacted",
        "insert_",
        "enter_",
        "put_your",
        "<",
        "your_",
    ];
    PH.iter().any(|p| v.contains(p))
}

/// Keys/values that explicitly disable authentication (key semantics, not image names).
pub fn disables_auth(key: &str, value: &str) -> Option<&'static str> {
    let w = words(key);
    let joined = w.join("_");
    let v = value.trim().to_ascii_lowercase();
    let truthy = matches!(v.as_str(), "1" | "true" | "yes" | "on" | "y");
    let falsy = matches!(v.as_str(), "0" | "false" | "no" | "off" | "n");
    if (joined.contains("allow_empty_password")
        || joined.contains("allow_blank_password")
        || joined.contains("allow_empty_root_password"))
        && (truthy || v.is_empty())
    {
        return Some("empty passwords are explicitly allowed");
    }
    if (joined.contains("allow_anonymous")
        || joined.contains("anonymous_access")
        || joined.contains("anonymous_enabled"))
        && truthy
    {
        return Some("anonymous access is explicitly allowed");
    }
    if joined.contains("auth_method") && matches!(v.as_str(), "trust" | "none") {
        return Some("trust/none authentication method accepts any client");
    }
    if (joined.ends_with("auth_enabled")
        || joined.ends_with("authentication_enabled")
        || joined.ends_with("security_enabled")
        || joined == "auth")
        && falsy
    {
        return Some("authentication is explicitly disabled");
    }
    if (joined.contains("disable_auth")
        || joined.contains("skip_auth")
        || joined.contains("no_auth")
        || joined.contains("auth_disabled"))
        && truthy
    {
        return Some("authentication is explicitly disabled");
    }
    if joined.contains("protected_mode") && falsy {
        return Some("protected mode is disabled");
    }
    if matches!(
        key,
        "--no-auth" | "--noauth" | "--skip-grant-tables" | "--disable-auth"
    ) {
        return Some("authentication is disabled by a command-line flag");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_splitting() {
        assert_eq!(words("DB_PASSWORD"), vec!["db", "password"]);
        assert_eq!(words("apiKey"), vec!["api", "key"]);
        assert_eq!(words("--requirepass"), vec!["requirepass"]);
        assert_eq!(
            words("clientSecretValue"),
            vec!["client", "secret", "value"]
        );
    }

    #[test]
    fn key_classification() {
        use CredentialKind::*;
        for (k, want) in [
            ("DB_PASSWORD", Some(Password)),
            ("POSTGRES_PASSWORD", Some(Password)),
            ("MYSQL_ROOT_PASSWORD", Some(Password)),
            ("--requirepass", Some(Password)),
            ("password", Some(Password)),
            ("API_TOKEN", Some(Token)),
            ("GITHUB_TOKEN", Some(Token)),
            ("apiKey", Some(ApiKey)),
            ("AWS_SECRET_ACCESS_KEY", Some(ApiKey)),
            ("JWT_SECRET", Some(SigningKey)),
            ("OAUTH_CLIENT_SECRET", Some(ClientSecret)),
            ("TLS_PRIVATE_KEY", Some(PrivateKey)),
            ("ENCRYPTION_KEY", Some(EncryptionKey)),
            ("APP_SECRET", Some(GenericSecret)),
            ("SVC_AUTH_KEY", Some(GenericSecret)),
            ("MYSQL_ALLOW_EMPTY_PASSWORD", None),
            ("MYSQL_RANDOM_ROOT_PASSWORD", None),
            ("DB_PASSWORD_FILE", None),
            ("PASSWORD_MIN_LENGTH", None),
            ("TOKEN_TTL", None),
            ("SECRET_NAME", None),
            ("DB_USER", None),
            ("LOG_LEVEL", None),
            ("AUTH_ENABLED", None),
            ("PORT", None),
        ] {
            assert_eq!(classify_key(k), want, "{k}");
        }
    }

    #[test]
    fn references_and_placeholders() {
        assert!(is_reference("${{ secrets.DB_PASSWORD }}"));
        assert!(is_reference("/run/secrets/db"));
        assert!(!is_reference("hunter2"));
        assert!(is_placeholder("<your-password>"));
        assert!(is_placeholder("********"));
        assert!(is_placeholder("REPLACE_ME"));
        assert!(!is_placeholder("admin123"));
    }

    #[test]
    fn auth_disabling() {
        assert!(disables_auth("MYSQL_ALLOW_EMPTY_PASSWORD", "yes").is_some());
        assert!(disables_auth("POSTGRES_HOST_AUTH_METHOD", "trust").is_some());
        assert!(disables_auth("ALLOW_ANONYMOUS_LOGIN", "true").is_some());
        assert!(disables_auth("XPACK_SECURITY_ENABLED", "false").is_some());
        assert!(disables_auth("--protected-mode", "no").is_some());
        assert!(disables_auth("AUTH_ENABLED", "true").is_none());
        assert!(disables_auth("LOG_LEVEL", "false").is_none());
    }
}
