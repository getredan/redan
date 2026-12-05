//! Where secret values come from.
//!
//! A secret's value in `[secrets]` or `--secret` is a [`SecretRef`]: the
//! value itself, `env://VAR` (a host environment variable),
//! `credential://NAME` (a file `redan login` wrote) or `vault://path#field`
//! (Vault KV v2). [`resolve_secret_value`] turns one into the real
//! value the proxy injects.

use std::collections::HashMap;
use std::io;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Where a secret's value comes from, parsed from how `[secrets]` or
/// `--secret` writes it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SecretRef<'a> {
    /// The value itself.
    Literal(&'a str),
    /// `env://VAR`: a host environment variable, read when the session
    /// starts.
    Env(&'a str),
    /// `credential://NAME`: what `redan login` stored, see
    /// [`read_credential`].
    Credential(&'a str),
    /// `vault://path#field`: a field of a Vault KV v2 secret.
    Vault(&'a str),
}

impl<'a> SecretRef<'a> {
    /// `value` as a reference. Anything without one of the schemes is a
    /// literal value.
    #[must_use]
    pub fn parse(value: &'a str) -> Self {
        if let Some(var) = value.strip_prefix("env://") {
            return Self::Env(var);
        }
        if let Some(name) = value.strip_prefix("credential://") {
            return Self::Credential(name);
        }
        if let Some(reference) = value.strip_prefix("vault://") {
            return Self::Vault(reference);
        }
        Self::Literal(value)
    }

    /// The name of the source, for messages: `literal`, `env`, `credential`
    /// or `vault`.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Literal(_) => "literal",
            Self::Env(_) => "env",
            Self::Credential(_) => "credential",
            Self::Vault(_) => "vault",
        }
    }
}

impl std::fmt::Display for SecretRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Literal(value) => f.write_str(value),
            Self::Env(var) => write!(f, "env://{var}"),
            Self::Credential(name) => write!(f, "credential://{name}"),
            Self::Vault(reference) => write!(f, "vault://{reference}"),
        }
    }
}

/// A literal holds the secret itself, so it isn't printed.
impl std::fmt::Debug for SecretRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Literal(_) => f.write_str("Literal([REDACTED])"),
            other => write!(f, "{}({other})", other.kind()),
        }
    }
}

/// The value of the variable `reference`, read with `lookup`, which returns
/// `None` when it is unset or not valid Unicode.
fn resolve_env_with(
    reference: &str,
    lookup: impl FnOnce(&str) -> Option<String>,
) -> Result<String, io::Error> {
    if reference.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "env:// variable name cannot be empty",
        ));
    }
    let value = lookup(reference).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("environment variable '{reference}' is not set"),
        )
    })?;
    if value.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("environment variable '{reference}' is set but empty"),
        ));
    }
    Ok(value)
}

/// Where `redan login` keeps credentials, one file per name.
#[must_use]
pub fn credentials_dir(home: &Path) -> PathBuf {
    home.join(".config/redan/credentials")
}

/// The file for credential `name`. Names look like env var names, so one
/// can't point outside [`credentials_dir`].
fn credential_path(home: &Path, name: &str) -> io::Result<PathBuf> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("credential names are letters, digits and underscores, got {name:?}"),
        ));
    }
    Ok(credentials_dir(home).join(name))
}

/// Stores `value` as credential `name`, readable only by you.
///
/// The value goes to a new file that then replaces the old one, so a
/// reader never sees half of it.
///
/// # Errors
///
/// Returns `InvalidInput` for a bad name or an empty value, and the I/O
/// error if the directory or file can't be written.
pub fn write_credential(home: &Path, name: &str, value: &str) -> io::Result<PathBuf> {
    let path = credential_path(home, name)?;
    let value = value.trim();
    if value.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the credential is empty",
        ));
    }
    let dir = credentials_dir(home);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let tmp = dir.join(format!(".{name}.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(value.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Reads credential `name` that `redan login` stored under `home`.
///
/// Like ssh with a private key, it refuses a file that isn't a regular file
/// owned by `owner`, or that others can read, and it doesn't follow a
/// symlink.
///
/// # Errors
///
/// Returns `InvalidInput` for a bad name, `NotFound` when there's no such
/// credential, `PermissionDenied` when the file fails a check, and
/// `InvalidData` when it's empty or not UTF-8.
pub fn read_credential(home: &Path, name: &str, owner: u32) -> io::Result<String> {
    let path = credential_path(home, name)?;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no credential {name}, run `redan login` to store one"),
                )
            } else {
                io::Error::new(e.kind(), format!("cannot open {}: {e}", path.display()))
            }
        })?;
    let meta = file.metadata()?;
    let refuse = |why: &str| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} {why}", path.display()),
        ))
    };
    if !meta.is_file() {
        return refuse("isn't a regular file");
    }
    if meta.uid() != owner {
        return refuse("doesn't belong to you");
    }
    if meta.mode() & 0o077 != 0 {
        return refuse("is unsafe because others can read it, `chmod 600` it");
    }
    let mut value = String::new();
    file.read_to_string(&mut value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} isn't UTF-8", path.display()),
        )
    })?;
    let value = value.trim();
    if value.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is empty", path.display()),
        ));
    }
    Ok(value.to_string())
}

/// Fetches secrets from `HashiCorp` Vault KV v2.
///
/// Reference format: `path#field` where path is the KV path and field
/// is the JSON key within the secret data.
///
/// Configuration via standard Vault environment variables:
/// - `VAULT_ADDR`: Vault server URL (default: `http://127.0.0.1:8200`)
/// - `VAULT_TOKEN`: authentication token
///
/// Falls back to `~/.vault-token` if `VAULT_TOKEN` is not set.
pub struct Vault {
    addr: String,
    token: zeroize::Zeroizing<String>,
}

impl Vault {
    /// Create from environment.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` of kind `NotFound` when neither `VAULT_TOKEN`
    /// nor `~/.vault-token` yields a token (including when `$HOME` is unset
    /// or the token is empty), or the underlying read error if
    /// `~/.vault-token` exists but cannot be read.
    pub fn from_env() -> Result<Self, io::Error> {
        let addr =
            std::env::var("VAULT_ADDR").unwrap_or_else(|_| "http://127.0.0.1:8200".to_string());

        let token = if let Ok(token) = std::env::var("VAULT_TOKEN") {
            token
        } else {
            let home = std::env::var("HOME")
                .map_err(|_| io::Error::new(io::ErrorKind::NotFound, "$HOME not set"))?;
            let token = std::fs::read_to_string(format!("{home}/.vault-token"))?;
            token.trim().to_string()
        };

        if token.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no Vault token: set VAULT_TOKEN or write to ~/.vault-token",
            ));
        }

        Ok(Self {
            addr,
            token: zeroize::Zeroizing::new(token),
        })
    }

    /// Create with explicit address and token (for testing).
    #[must_use]
    pub fn new(addr: &str, token: &str) -> Self {
        Self {
            addr: addr.to_string(),
            token: zeroize::Zeroizing::new(token.to_string()),
        }
    }
}

/// Vault KV v2 response envelope: `{"data": {"data": {"field": "value"}}}`.
#[derive(Deserialize)]
struct VaultKv2Response {
    data: VaultKv2Wrapper,
}

#[derive(Deserialize)]
struct VaultKv2Wrapper {
    data: HashMap<String, String>,
}

impl Vault {
    /// The field `reference` (`path#field`) points at.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` when `reference` has no `#field`, and an error
    /// when the request fails or the secret has no such field.
    pub fn resolve(&self, reference: &str) -> Result<String, io::Error> {
        let (path, field) = reference.split_once('#').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("vault reference must be path#field, got: {reference}"),
            )
        })?;

        // Vault KV v2: GET /v1/secret/data/<path>
        // The mount point is "secret" by default. If the path already
        // starts with the mount, the user can use the full API path.
        let path_in_mount = path.strip_prefix("secret/").unwrap_or(path);
        let api_path = format!("secret/data/{path_in_mount}");

        let url = format!("{}/v1/{api_path}", self.addr);

        let mut response = ureq::get(&url)
            .header("X-Vault-Token", self.token.as_str())
            .call()
            .map_err(|e| io::Error::other(format!("vault request failed: {e}")))?;

        let body = response
            .body_mut()
            .read_to_string()
            .map_err(|e| io::Error::other(format!("vault response read failed: {e}")))?;

        let envelope: VaultKv2Response = serde_json::from_str(&body)
            .map_err(|e| io::Error::other(format!("vault response parse failed: {e}")))?;

        envelope.data.data.get(field).cloned().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("field '{field}' not found at vault path '{path}'"),
            )
        })
    }
}

/// The real value behind `reference`, a [`SecretRef`] as `[secrets]` or
/// `--secret` writes it.
///
/// # Errors
///
/// Returns an `io::Error` for a `vault://` reference when no Vault token is
/// available or the lookup fails (see [`Vault::from_env`] and
/// [`Vault::resolve`]), for an `env://` reference when the name is empty
/// (`InvalidInput`), the variable is unset (`NotFound`), or it is set but
/// empty (`InvalidData`), and for a `credential://` reference when
/// [`read_credential`] refuses the file. Literal values never fail.
pub fn resolve_secret_value(reference: &str) -> Result<String, io::Error> {
    resolve(SecretRef::parse(reference))
}

/// The real value behind `reference`.
///
/// # Errors
///
/// The same as [`resolve_secret_value`].
pub fn resolve(reference: SecretRef<'_>) -> Result<String, io::Error> {
    // SAFETY: getuid(2) takes no arguments and always succeeds.
    let uid = unsafe { libc::getuid() };
    resolve_with(reference, |name| std::env::var(name).ok(), uid)
}

/// Same as [`resolve`], with the `env://` lookup supplied by the caller so
/// tests don't have to touch the process environment.
fn resolve_with(
    reference: SecretRef<'_>,
    env_lookup: impl FnOnce(&str) -> Option<String>,
    uid: u32,
) -> Result<String, io::Error> {
    match reference {
        SecretRef::Literal(value) => Ok(value.to_string()),
        SecretRef::Env(var) => resolve_env_with(var, env_lookup),
        SecretRef::Credential(name) => {
            let home = env_lookup("HOME")
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))?;
            read_credential(Path::new(&home), name, uid)
        }
        SecretRef::Vault(reference) => Vault::from_env()?.resolve(reference),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own_uid() -> u32 {
        // SAFETY: getuid(2) takes no arguments and always succeeds.
        unsafe { libc::getuid() }
    }

    #[test]
    fn credential_written_by_login_reads_back() {
        let home = tempfile::tempdir().unwrap();

        let path = write_credential(home.path(), "CLAUDE_CODE_OAUTH_TOKEN", "tok-1\n").unwrap();

        assert_eq!(
            path,
            home.path()
                .join(".config/redan/credentials/CLAUDE_CODE_OAUTH_TOKEN")
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700);
        assert_eq!(
            read_credential(home.path(), "CLAUDE_CODE_OAUTH_TOKEN", own_uid()).unwrap(),
            "tok-1"
        );
        write_credential(home.path(), "CLAUDE_CODE_OAUTH_TOKEN", "tok-2").unwrap();
        assert_eq!(
            read_credential(home.path(), "CLAUDE_CODE_OAUTH_TOKEN", own_uid()).unwrap(),
            "tok-2"
        );
    }

    #[test]
    fn credential_others_can_read_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let path = write_credential(home.path(), "TOKEN", "tok").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

        let err = read_credential(home.path(), "TOKEN", own_uid()).unwrap_err();

        assert!(err.to_string().contains("others can read it"), "{err}");
    }

    #[test]
    fn credential_of_another_user_or_behind_a_symlink_is_refused() {
        let home = tempfile::tempdir().unwrap();
        write_credential(home.path(), "TOKEN", "tok").unwrap();
        let err = read_credential(home.path(), "TOKEN", own_uid() + 1).unwrap_err();
        assert!(err.to_string().contains("doesn't belong to you"), "{err}");

        let dir = credentials_dir(home.path());
        std::fs::write(home.path().join("elsewhere"), "tok").unwrap();
        std::os::unix::fs::symlink(home.path().join("elsewhere"), dir.join("LINK")).unwrap();
        assert!(read_credential(home.path(), "LINK", own_uid()).is_err());
    }

    #[test]
    fn credential_name_must_look_like_an_env_var() {
        let home = tempfile::tempdir().unwrap();
        for name in ["", "../TOKEN", "A/B", "A B", "."] {
            assert_eq!(
                write_credential(home.path(), name, "tok")
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput,
                "{name}"
            );
            assert_eq!(
                read_credential(home.path(), name, own_uid())
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput,
                "{name}"
            );
        }
    }

    #[test]
    fn missing_or_empty_credential_says_to_log_in() {
        let home = tempfile::tempdir().unwrap();
        let err = read_credential(home.path(), "TOKEN", own_uid()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("redan login"), "{err}");

        assert_eq!(
            write_credential(home.path(), "TOKEN", " \n")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn credential_scheme_reads_from_home() {
        let home = tempfile::tempdir().unwrap();
        write_credential(home.path(), "TOKEN", "tok").unwrap();
        let home_str = home.path().to_str().unwrap().to_string();
        let vars = [("HOME", home_str.as_str())];

        let value = resolve_with(
            SecretRef::parse("credential://TOKEN"),
            lookup_in(&vars),
            own_uid(),
        );

        assert_eq!(value.unwrap(), "tok");
    }

    /// Builds an env lookup over a fixed list of variables, so tests never
    /// touch the process environment.
    fn lookup_in<'a>(vars: &'a [(&'a str, &'a str)]) -> impl FnOnce(&str) -> Option<String> + 'a {
        move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_string())
        }
    }

    #[test]
    fn vault_reference_requires_hash() {
        let vault = Vault::new("http://127.0.0.1:8200", "test-token");
        let err = vault.resolve("no-field-separator").unwrap_err();
        assert!(err.to_string().contains("path#field"));
    }

    #[test]
    fn serde_parses_kv2_response() {
        let json = r#"{"request_id":"abc","data":{"data":{"github_token":"ghp_test123","npm_token":"npm_test456"},"metadata":{"version":1}}}"#;
        let envelope: VaultKv2Response = serde_json::from_str(json).unwrap();
        assert_eq!(
            envelope.data.data.get("github_token").unwrap(),
            "ghp_test123"
        );
        assert_eq!(envelope.data.data.get("npm_token").unwrap(), "npm_test456");
        assert!(!envelope.data.data.contains_key("nonexistent"));
    }

    #[test]
    fn serde_parses_kv2_with_whitespace() {
        let json = r#"{
            "data": {
                "data": {
                    "key": "value with spaces"
                }
            }
        }"#;
        let envelope: VaultKv2Response = serde_json::from_str(json).unwrap();
        assert_eq!(envelope.data.data.get("key").unwrap(), "value with spaces");
    }

    #[test]
    fn serde_handles_json_escapes_in_values() {
        // Escaped quotes in JSON values must round-trip correctly.
        let json = r#"{"data":{"data":{"token":"value\"with\\escapes"}}}"#;
        let envelope: VaultKv2Response = serde_json::from_str(json).unwrap();
        assert_eq!(
            envelope.data.data.get("token").unwrap(),
            r#"value"with\escapes"#
        );
    }

    #[test]
    fn serde_handles_unicode_escapes() {
        let json = r#"{"data":{"data":{"emoji":"\u0041\u0042\u0043"}}}"#;
        let envelope: VaultKv2Response = serde_json::from_str(json).unwrap();
        assert_eq!(envelope.data.data.get("emoji").unwrap(), "ABC");
    }

    #[test]
    fn env_reads_set_variable() {
        let vars = [("_REDAN_TEST_VAR", "test-secret-value")];
        assert_eq!(
            resolve_env_with("_REDAN_TEST_VAR", lookup_in(&vars)).unwrap(),
            "test-secret-value"
        );
    }

    #[test]
    fn env_errors_on_unset_variable() {
        let err = resolve_env_with("_REDAN_TEST_UNSET", lookup_in(&[])).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            err.to_string(),
            "environment variable '_REDAN_TEST_UNSET' is not set"
        );
    }

    #[test]
    fn env_errors_on_empty_variable() {
        let vars = [("_REDAN_TEST_EMPTY", "")];
        let err = resolve_env_with("_REDAN_TEST_EMPTY", lookup_in(&vars)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            err.to_string(),
            "environment variable '_REDAN_TEST_EMPTY' is set but empty"
        );
    }

    #[test]
    fn env_errors_on_empty_var_name() {
        let err = resolve_env_with("", |_| panic!("lookup must not run")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("empty"));
    }

    #[test]
    fn resolve_env_scheme() {
        let vars = [("_REDAN_TEST_SCHEME", "from-env")];
        assert_eq!(
            resolve_with(
                SecretRef::parse("env://_REDAN_TEST_SCHEME"),
                lookup_in(&vars),
                0
            )
            .unwrap(),
            "from-env"
        );
    }

    #[test]
    fn resolve_env_scheme_unset_errors() {
        let err = resolve_with(
            SecretRef::parse("env://_REDAN_TEST_SCHEME_UNSET"),
            lookup_in(&[]),
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("not set"));
    }

    #[test]
    fn resolve_literal_no_scheme() {
        assert_eq!(resolve_secret_value("plain-value").unwrap(), "plain-value");
        assert_eq!(
            resolve_secret_value("ghp_abc123!@#$%").unwrap(),
            "ghp_abc123!@#$%"
        );
    }

    #[test]
    fn a_secret_ref_reads_back_as_it_was_written() {
        for (value, kind) in [
            ("sk-ant-123", "literal"),
            ("env://ANTHROPIC_API_KEY", "env"),
            ("credential://CLAUDE_CODE_OAUTH_TOKEN", "credential"),
            ("vault://ci/github#token", "vault"),
            ("vault:/not-a-scheme", "literal"),
        ] {
            let reference = SecretRef::parse(value);
            assert_eq!(reference.kind(), kind, "{value}");
            assert_eq!(reference.to_string(), value);
        }
    }

    #[test]
    fn a_literal_secret_ref_is_not_debug_printed() {
        assert_eq!(
            format!("{:?}", SecretRef::parse("sk-ant-123")),
            "Literal([REDACTED])"
        );
        assert_eq!(
            format!("{:?}", SecretRef::parse("env://KEY")),
            "env(env://KEY)"
        );
    }

    // Live Vault integration tests are in tests/vault.rs.
}
