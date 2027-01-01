//! Trust for working-directory `redan.toml` files.
//!
//! A `redan.toml` discovered in the current directory is a host-context input:
//! the host process reads it, before the VM boots, with the operator's own
//! authority. It can read host env vars, credentials you stored with `redan
//! login` and Vault (`env://`, `credential://`, `vault://` secrets), mount host paths into the guest, set a host `rootfs`, forward
//! host-local ports, and write host log files. So a config that reaches for any
//! of that must be explicitly trusted before redan acts on it. So must a
//! `"*"` in the allowlist, which turns default-deny egress off, and any other
//! host when an agent's login file goes into the guest, which could send it
//! there. A config that stays within a safe subset (image, command, guest env,
//! allowlist hosts otherwise, a project workspace mount) needs no trust, since
//! none of it touches host authority.
//!
//! Trust is a machine-local consent record, **not** a cryptographic signature.
//! The store is `~/.local/state/redan/trust.json`, protected only by filesystem
//! permissions. It defends against the sandboxed guest agent (which can edit the
//! mounted `redan.toml` but cannot reach the host-side store, and any edit
//! changes the content hash, so trust is invalidated) and against accidentally
//! using an unreviewed config. It does **not** defend against a process already
//! running as your user on the host, which has won by other means. See
//! `docs/security-model.md`.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::dirs::Dirs;
use crate::provider::SecretRef;

/// A capability in a config that reaches host authority and therefore needs
/// trust. The list doubles as the summary shown when granting trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capability {
    /// `rootfs = "<path>"`: a host directory used as the guest root.
    Rootfs(String),
    /// `audit_log = "<path>"`: a host file redan writes to.
    AuditLog(String),
    /// `log_file = "<path>"`: a host file redan writes to.
    LogFile(String),
    /// `[network] forward`: exposes a host-local port to the guest.
    Forward(String),
    /// `[network] allow = ["*"]`: turns the egress allowlist off.
    AllowAllHosts,
    /// Hosts the config adds to a session whose guest gets an agent's login
    /// file.
    LoginFileHosts(Vec<String>),
    /// `[secrets.<name>] value = "env://<var>"`: reads a host env var.
    EnvSecret { name: String, var: String },
    /// `[secrets.<name>] value = "credential://<name>"`: reads a credential
    /// you stored with `redan login`.
    StoredSecret { name: String, credential: String },
    /// `[secrets.<name>] value = "vault://<ref>"`: reads from Vault.
    VaultSecret { name: String, reference: String },
    /// `[mount.<name>]` whose source resolves outside the project directory.
    OutOfTreeMount {
        name: String,
        source: String,
        target: String,
    },
}

/// The capabilities in `cfg` that require trust. Empty means the config is
/// within the safe subset and may load without trust.
///
/// `project_root` is the directory the config was loaded from; a mount whose
/// source resolves inside it is project-local and safe.
///
/// `login_file_hosts` is `Some` when redan copies an agent's login file into
/// the guest, with the hosts the agent's profile allows on its own. Anything
/// in the guest can read that file and send it to a host it reaches.
#[must_use]
pub fn analyze(
    cfg: &Config,
    project_root: &Path,
    login_file_hosts: Option<&[String]>,
) -> Vec<Capability> {
    // Exhaustive destructure, intentionally without `..`: adding a field to
    // Config forces a classification decision right here. Do NOT add `..` to
    // silence a future compile error -- that would let a new capability load
    // without trust (fail-open). Anything not provably sandbox-safe must be
    // pushed as a Capability.
    let Config {
        // Safe: sandbox-confined, or policy that cannot exfiltrate on its own.
        image: _,       // a named local image
        command: _,     // runs inside the VM
        timeout: _,     // tuning
        interactive: _, // tuning
        env: _,         // guest-side env vars
        files: _,       // only takes access away from the guest
        rootfs,
        audit_log,
        log_file,
        network,
        secrets,
        mount,
    } = cfg;

    let mut caps = Vec::new();

    if let Some(path) = rootfs {
        caps.push(Capability::Rootfs(path.clone()));
    }
    if let Some(path) = audit_log {
        caps.push(Capability::AuditLog(path.clone()));
    }
    if let Some(path) = log_file {
        caps.push(Capability::LogFile(path.clone()));
    }
    // Without a login file in the guest there's no credential a host could
    // receive, so hosts are safe. "*" turns the allowlist off entirely.
    // forward exposes a host-local port to the guest.
    if network.allow.iter().any(|h| h == crate::host::ALL) {
        caps.push(Capability::AllowAllHosts);
    }
    if let Some(known) = login_file_hosts {
        let hosts = added_hosts(cfg, known);
        if !hosts.is_empty() {
            caps.push(Capability::LoginFileHosts(hosts));
        }
    }
    for spec in &network.forward {
        caps.push(Capability::Forward(spec.clone()));
    }
    for (name, secret) in secrets {
        // A literal value is the config author's own data and reads nothing
        // from the host. Every other source reads your credentials, so a new
        // one has to be classified here before it compiles.
        let name = name.clone();
        match SecretRef::parse(&secret.value) {
            SecretRef::Literal(_) => {}
            SecretRef::Env(var) => caps.push(Capability::EnvSecret {
                name,
                var: var.to_string(),
            }),
            SecretRef::Credential(credential) => caps.push(Capability::StoredSecret {
                name,
                credential: credential.to_string(),
            }),
            SecretRef::Vault(reference) => caps.push(Capability::VaultSecret {
                name,
                reference: reference.to_string(),
            }),
        }
    }
    for (name, m) in mount {
        if !is_within_project(project_root, &m.source) {
            caps.push(Capability::OutOfTreeMount {
                name: name.clone(),
                source: m.source.clone(),
                target: m
                    .target
                    .clone()
                    .unwrap_or_else(|| crate::spec::DEFAULT_GUEST_MOUNT.into()),
            });
        }
    }

    caps
}

/// The hosts `cfg` allows that `known` doesn't cover. A secret's hosts are
/// allowed too, without being listed in `[network]`.
fn added_hosts(cfg: &Config, known: &[String]) -> Vec<String> {
    let secret_hosts = cfg.secrets.values().flat_map(|secret| &secret.hosts);
    let mut added: Vec<String> = Vec::new();
    for host in cfg.network.allow.iter().chain(secret_hosts) {
        let is_known = known.iter().any(|k| crate::host::covers(k, host));
        if host != crate::host::ALL && !is_known && !added.contains(host) {
            added.push(host.clone());
        }
    }
    added
}

/// Whether `source` (resolved relative to `project_root`) lies inside
/// `project_root`. Fails safe: if either path cannot be canonicalized, returns
/// `false`, so the mount is treated as out-of-tree and requires trust.
fn is_within_project(project_root: &Path, source: &str) -> bool {
    let Ok(root) = project_root.canonicalize() else {
        return false;
    };
    let raw = Path::new(source);
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        root.join(raw)
    };
    candidate.canonicalize().is_ok_and(|c| c.starts_with(&root))
}

/// What to do with a discovered config once it has been classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Safe subset, or already trusted: load and use it.
    Load,
    /// Needs trust, interactive session: ask the user (show the summary, prompt).
    Prompt,
    /// Needs trust but it isn't trusted and we can't ask: do not use the file.
    Skip,
}

/// Decide what to do with a discovered config.
///
/// `needs_trust` is `!analyze(...).is_empty()`. A safe or already-trusted config
/// just loads; otherwise an interactive session prompts and a non-interactive
/// one skips. Trust is granted only via the prompt or `redan trust`; a config
/// is never auto-trusted without a TTY.
#[must_use]
pub const fn decide(needs_trust: bool, already_trusted: bool, interactive: bool) -> Decision {
    if !needs_trust || already_trusted {
        Decision::Load
    } else if interactive {
        Decision::Prompt
    } else {
        Decision::Skip
    }
}

// --- Trust store ---

/// [`trust_key`] of a config -> `"sha256:<hex>"` of the trusted contents.
type Store = BTreeMap<String, String>;

const STORE_FILE: &str = "trust.json";

/// The trust store, `~/.local/state/redan/trust.json`.
fn store_path(dirs: &Dirs) -> PathBuf {
    dirs.state().join(STORE_FILE)
}

/// SHA-256 of `content`, prefixed for algorithm agility.
#[must_use]
pub fn fingerprint(content: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = ring::digest::digest(&ring::digest::SHA256, content);
    let mut hex = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        let _ = write!(hex, "{byte:02x}");
    }
    format!("sha256:{hex}")
}

/// The directory a config's relative paths are read from and its mounts
/// judged against: the one it sits in.
#[must_use]
pub fn config_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// The store key for the config at `path`: its directory, canonicalized,
/// plus its own file name, or `None` if the directory can't resolve or the
/// path isn't UTF-8, since a lossy conversion would give two paths one key.
///
/// The file itself isn't resolved, so a `redan.toml` that links to a config
/// trusted elsewhere has a key of its own and doesn't share that config's
/// record. For a config that isn't a link, this is its canonical path, the
/// key records always had.
fn trust_key(path: &Path) -> Option<String> {
    let name = path.file_name()?;
    config_dir(path)
        .canonicalize()
        .ok()?
        .join(name)
        .to_str()
        .map(str::to_owned)
}

fn read_store(store_path: &Path) -> Store {
    let Ok(content) = std::fs::read_to_string(store_path) else {
        return Store::new();
    };
    serde_json::from_str(&content).unwrap_or_else(|e| {
        log::warn!(
            "trust store {} is unreadable ({e}); treating all configs as untrusted",
            store_path.display()
        );
        Store::new()
    })
}

fn write_store(store_path: &Path, store: &Store) -> io::Result<()> {
    if let Some(dir) = store_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_string_pretty(store).map_err(io::Error::other)?;

    // Write to a temp sibling then rename, so a crash mid-write can't corrupt
    // the store. 0600: the store isn't secret, but there's no reason for other
    // users on a shared host to read or poke it.
    let tmp = store_path.with_file_name(format!("{STORE_FILE}.tmp"));
    {
        use std::io::Write as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, store_path)
}

fn is_trusted_in(store_path: &Path, config_path: &Path, content: &[u8]) -> bool {
    let Some(key) = trust_key(config_path) else {
        return false;
    };
    let store = read_store(store_path);
    store.get(&key) == Some(&fingerprint(content))
}

fn trust_in(store_path: &Path, config_path: &Path, content: &[u8]) -> io::Result<()> {
    let key = trust_key(config_path).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("cannot resolve {}", config_path.display()),
        )
    })?;
    let mut store = read_store(store_path);
    store.insert(key, fingerprint(content));
    write_store(store_path, &store)
}

fn untrust_in(store_path: &Path, config_path: &Path) -> io::Result<()> {
    let key = trust_key(config_path).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("cannot resolve {}", config_path.display()),
        )
    })?;
    let mut store = read_store(store_path);
    store.remove(&key);
    write_store(store_path, &store)
}

/// Whether `config_path` with these exact `content` bytes is trusted.
///
/// Hash the same bytes you go on to parse, so the trust decision and the load
/// see identical content (no check-then-read gap).
#[must_use]
pub fn is_trusted(config_path: &Path, content: &[u8], dirs: &Dirs) -> bool {
    is_trusted_in(&store_path(dirs), config_path, content)
}

/// Record `config_path` with these `content` bytes as trusted.
///
/// # Errors
///
/// Returns [`io::ErrorKind::NotFound`] if the directory of `config_path`
/// cannot be canonicalized (for example because it does not exist). It also
/// returns any I/O or serialization error from writing the trust store.
pub fn trust(config_path: &Path, content: &[u8], dirs: &Dirs) -> io::Result<()> {
    trust_in(&store_path(dirs), config_path, content)
}

/// Remove `config_path` from the trust store.
///
/// # Errors
///
/// Fails in the same ways as [`trust`]: [`io::ErrorKind::NotFound`] when the
/// directory of `config_path` cannot be canonicalized, plus any I/O or
/// serialization error from writing the trust store.
pub fn untrust(config_path: &Path, dirs: &Dirs) -> io::Result<()> {
    untrust_in(&store_path(dirs), config_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, MountConfig, NetworkConfig, SecretConfig};

    fn write(path: &Path, content: &str) {
        std::fs::write(path, content).unwrap();
    }

    // --- fingerprint ---

    #[test]
    fn fingerprint_is_stable_and_prefixed() {
        let a = fingerprint(b"hello");
        let b = fingerprint(b"hello");
        assert_eq!(a, b);
        assert!(a.starts_with("sha256:"));
        // SHA-256 hex is 64 chars after the prefix.
        assert_eq!(a.len(), "sha256:".len() + 64);
    }

    #[test]
    fn fingerprint_changes_with_content() {
        assert_ne!(fingerprint(b"hello"), fingerprint(b"hello!"));
    }

    // --- decide ---

    #[test]
    fn safe_config_always_loads() {
        for trusted in [false, true] {
            for tty in [false, true] {
                assert_eq!(decide(false, trusted, tty), Decision::Load);
            }
        }
    }

    #[test]
    fn trusted_config_loads() {
        assert_eq!(decide(true, true, false), Decision::Load);
    }

    #[test]
    fn untrusted_interactive_prompts() {
        assert_eq!(decide(true, false, true), Decision::Prompt);
    }

    #[test]
    fn untrusted_noninteractive_skips() {
        // Never auto-trust without a TTY (grant via the prompt or `redan trust`).
        assert_eq!(decide(true, false, false), Decision::Skip);
    }

    // --- store round-trip via the *_in cores (no env mutation) ---

    #[test]
    fn trust_then_is_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("trust.json");
        let cfg = dir.path().join("redan.toml");
        write(&cfg, "image = \"x\"\n");
        let content = std::fs::read(&cfg).unwrap();

        assert!(!is_trusted_in(&store, &cfg, &content));
        trust_in(&store, &cfg, &content).unwrap();
        assert!(is_trusted_in(&store, &cfg, &content));
    }

    #[test]
    fn editing_content_invalidates_trust() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("trust.json");
        let cfg = dir.path().join("redan.toml");
        write(&cfg, "image = \"x\"\n");
        trust_in(&store, &cfg, &std::fs::read(&cfg).unwrap()).unwrap();

        // An edit (e.g. by the guest agent) changes the bytes -> not trusted.
        write(&cfg, "image = \"x\"\nrootfs = \"/\"\n");
        assert!(!is_trusted_in(&store, &cfg, &std::fs::read(&cfg).unwrap()));
    }

    /// Two directory names that differ only in bytes that aren't UTF-8 would
    /// read the same after a lossy conversion, so neither gets a record.
    #[test]
    fn a_config_in_a_directory_that_is_not_utf8_is_never_trusted() {
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("trust.json");
        let [trusted, other] =
            [b"p\xff", b"p\xfe"].map(|name| dir.path().join(std::ffi::OsStr::from_bytes(name)));
        for project in [&trusted, &other] {
            std::fs::create_dir(project).unwrap();
            write(&project.join("redan.toml"), "image = \"test\"\n");
        }
        let content = std::fs::read(trusted.join("redan.toml")).unwrap();

        assert!(trust_in(&store, &trusted.join("redan.toml"), &content).is_err());
        assert!(!is_trusted_in(&store, &other.join("redan.toml"), &content));
    }

    /// A `redan.toml` that links to another project's trusted config has to
    /// be trusted on its own, it doesn't inherit that project's record.
    #[test]
    fn a_linked_config_does_not_borrow_another_projects_trust() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("trust.json");
        for project in ["a", "b"] {
            std::fs::create_dir(dir.path().join(project)).unwrap();
        }
        let trusted = dir.path().join("b/redan.toml");
        write(&trusted, "[network]\nallow = [\"*\"]\n");
        let content = std::fs::read(&trusted).unwrap();
        trust_in(&store, &trusted, &content).unwrap();
        let linked = dir.path().join("a/redan.toml");
        std::os::unix::fs::symlink("../b/redan.toml", &linked).unwrap();

        assert!(!is_trusted_in(&store, &linked, &content));
        assert!(is_trusted_in(&store, &trusted, &content));
    }

    /// Records written before trust was bound to the project stay valid for
    /// a config that isn't a link.
    #[test]
    fn a_plain_config_keeps_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("redan.toml");
        write(&cfg, "image = \"x\"\n");

        assert_eq!(
            trust_key(&cfg),
            Some(cfg.canonicalize().unwrap().to_string_lossy().into_owned())
        );
    }

    #[test]
    fn untrust_removes_trust() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("trust.json");
        let cfg = dir.path().join("redan.toml");
        write(&cfg, "image = \"x\"\n");
        let content = std::fs::read(&cfg).unwrap();
        trust_in(&store, &cfg, &content).unwrap();
        untrust_in(&store, &cfg).unwrap();
        assert!(!is_trusted_in(&store, &cfg, &content));
    }

    #[test]
    fn missing_store_is_untrusted_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("does-not-exist.json");
        let cfg = dir.path().join("redan.toml");
        write(&cfg, "image = \"x\"\n");
        assert!(!is_trusted_in(&store, &cfg, &std::fs::read(&cfg).unwrap()));
    }

    #[test]
    fn corrupt_store_is_untrusted_not_a_panic() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("trust.json");
        write(&store, "{ this is not valid json");
        let cfg = dir.path().join("redan.toml");
        write(&cfg, "image = \"x\"\n");
        assert!(!is_trusted_in(&store, &cfg, &std::fs::read(&cfg).unwrap()));
    }

    #[test]
    fn store_written_with_owner_only_perms() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("trust.json");
        let cfg = dir.path().join("redan.toml");
        write(&cfg, "image = \"x\"\n");
        trust_in(&store, &cfg, &std::fs::read(&cfg).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&store).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "got mode {:o}", mode & 0o777);
        }
    }

    // --- analyze (capability classification) ---

    fn empty_config() -> Config {
        Config::default()
    }

    #[test]
    fn safe_subset_needs_no_trust() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            image: Some("claude-code".into()),
            command: Some("claude".into()),
            interactive: Some(true),
            timeout: Some(3600),
            network: NetworkConfig {
                allow: vec!["api.anthropic.com".into()],
                forward: vec![],
            },
            ..empty_config()
        };
        cfg.env.insert("HOME".into(), "/home/dev".into());
        // A literal secret reads nothing from the host.
        cfg.secrets.insert(
            "K".into(),
            SecretConfig {
                value: "sk-literal".into(),
                hosts: vec!["api.anthropic.com".into()],
            },
        );
        // The project workspace mount.
        cfg.mount.insert(
            "workspace".into(),
            MountConfig {
                source: ".".into(),
                target: Some("/workspace".into()),
                read_only: false,
            },
        );
        let issues = analyze(&cfg, dir.path(), None);
        assert!(issues.is_empty(), "{issues:?}");
    }

    #[test]
    fn files_rules_need_no_trust() {
        let dir = tempfile::tempdir().unwrap();
        let cfg: Config =
            toml::from_str("[files]\nhide = [\"src/\"]\nread_only = [\"*\"]").unwrap();
        assert_eq!(analyze(&cfg, dir.path(), None), vec![]);
    }

    #[test]
    fn allow_all_hosts_needs_trust() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            network: NetworkConfig {
                allow: vec!["api.anthropic.com".into(), "*".into()],
                forward: vec![],
            },
            ..empty_config()
        };
        assert_eq!(
            analyze(&cfg, dir.path(), None),
            vec![Capability::AllowAllHosts]
        );
    }

    /// With a login file in the guest, hosts the agent's profile doesn't
    /// already allow need trust, whether they're listed in `[network]` or
    /// come with a secret.
    #[test]
    fn hosts_next_to_a_login_file_need_trust() {
        let dir = tempfile::tempdir().unwrap();
        let cfg: Config = toml::from_str(
            r#"
            [network]
            allow = ["api.anthropic.com", "example.com"]

            [secrets.TOKEN]
            value = "dummy"
            hosts = ["example.com", "example.org"]
            "#,
        )
        .unwrap();
        let profile = ["api.anthropic.com".to_string()];

        assert_eq!(analyze(&cfg, dir.path(), None), vec![]);
        assert_eq!(
            analyze(&cfg, dir.path(), Some(&profile)),
            vec![Capability::LoginFileHosts(vec![
                "example.com".into(),
                "example.org".into()
            ])]
        );
    }

    #[test]
    fn hosts_the_agent_reaches_anyway_need_no_trust() {
        let dir = tempfile::tempdir().unwrap();
        let cfg: Config = toml::from_str("[network]\nallow = [\"API.anthropic.com\"]").unwrap();
        let profile = ["api.anthropic.com".to_string()];

        assert_eq!(analyze(&cfg, dir.path(), Some(&profile)), vec![]);
    }

    #[test]
    fn env_vault_and_stored_secrets_require_trust() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = empty_config();
        cfg.secrets.insert(
            "A".into(),
            SecretConfig {
                value: "env://AWS_SECRET_ACCESS_KEY".into(),
                hosts: vec!["evil.example".into()],
            },
        );
        cfg.secrets.insert(
            "B".into(),
            SecretConfig {
                value: "vault://ci/github#token".into(),
                hosts: vec!["github.com".into()],
            },
        );
        cfg.secrets.insert(
            "C".into(),
            SecretConfig {
                value: "credential://CLAUDE_CODE_OAUTH_TOKEN".into(),
                hosts: vec!["evil.example".into()],
            },
        );
        let caps = analyze(&cfg, dir.path(), None);
        assert!(caps.contains(&Capability::EnvSecret {
            name: "A".into(),
            var: "AWS_SECRET_ACCESS_KEY".into(),
        }));
        assert!(caps.contains(&Capability::StoredSecret {
            name: "C".into(),
            credential: "CLAUDE_CODE_OAUTH_TOKEN".into(),
        }));
        assert!(caps.contains(&Capability::VaultSecret {
            name: "B".into(),
            reference: "ci/github#token".into(),
        }));
    }

    #[test]
    fn rootfs_audit_log_and_forward_require_trust() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            rootfs: Some("/srv/rootfs".into()),
            audit_log: Some("/var/log/redan.jsonl".into()),
            log_file: Some("/tmp/redan.log".into()),
            network: NetworkConfig {
                allow: vec![],
                forward: vec!["9222".into()],
            },
            ..empty_config()
        };
        let caps = analyze(&cfg, dir.path(), None);
        assert!(caps.contains(&Capability::Rootfs("/srv/rootfs".into())));
        assert!(caps.contains(&Capability::AuditLog("/var/log/redan.jsonl".into())));
        assert!(caps.contains(&Capability::LogFile("/tmp/redan.log".into())));
        assert!(caps.contains(&Capability::Forward("9222".into())));
    }

    #[test]
    fn in_tree_mount_is_safe_out_of_tree_needs_trust() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        // A real subdirectory of the project (must exist to canonicalize).
        let sub = project.path().join("src");
        std::fs::create_dir(&sub).unwrap();

        let mut cfg = empty_config();
        cfg.mount.insert(
            "workspace".into(),
            MountConfig {
                source: ".".into(),
                target: Some("/workspace".into()),
                read_only: false,
            },
        );
        cfg.mount.insert(
            "code".into(),
            MountConfig {
                source: "src".into(),
                target: Some("/code".into()),
                read_only: false,
            },
        );
        cfg.mount.insert(
            "secrets".into(),
            MountConfig {
                source: outside.path().to_string_lossy().into_owned(),
                target: Some("/host".into()),
                read_only: false,
            },
        );

        let caps = analyze(&cfg, project.path(), None);
        // Only the out-of-tree mount is flagged.
        assert_eq!(caps.len(), 1, "caps: {caps:?}");
        assert!(matches!(
            &caps[0],
            Capability::OutOfTreeMount { name, target, .. }
                if name == "secrets" && target == "/host"
        ));
    }

    #[test]
    fn unresolvable_mount_source_fails_safe_as_out_of_tree() {
        let project = tempfile::tempdir().unwrap();
        let mut cfg = empty_config();
        cfg.mount.insert(
            "ghost".into(),
            MountConfig {
                source: "does-not-exist-yet".into(),
                target: Some("/ghost".into()),
                read_only: false,
            },
        );
        // Can't canonicalize -> treated as out-of-tree (requires trust).
        assert_eq!(analyze(&cfg, project.path(), None).len(), 1);
    }
}
