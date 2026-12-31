//! The admin policy: an optional, root-owned file that narrows what redan
//! allows on this machine, and that nothing you configure can loosen.
//!
//! The file is checked the way sudo checks sudoers: every directory above it
//! and the file itself must belong to root and not be writable by group or
//! others, and it's opened without following a link and checked on the open
//! fd, so the file that's parsed is the one that was checked. A missing file
//! means no policy. A file that fails a check or doesn't parse stops redan.

use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Where the policy lives. It's fixed, since an env var or flag that could
/// point elsewhere could point at a missing file, which means no policy.
pub const POLICY_PATH: &str = "/etc/redan/policy.toml";

/// The policy format this redan reads.
pub const VERSION: u32 = 1;

/// Largest policy file redan reads, far above any real one.
const MAX_POLICY_BYTES: u64 = 1 << 20;

/// The policy file's contents.
///
/// ```toml
/// version = 1
/// min_redan = "0.4.0"
///
/// [agents]
/// allow = ["claude"]
///
/// [network]
/// allow = ["api.anthropic.com", "registry.npmjs.org"]
/// forward_ports = [5432]
///
/// [files]
/// hide = [".env", "*.key"]
///
/// [protected]
/// remotes = ["git.example.com/finance/**"]
/// paths = ["/srv/secret-checkout"]
/// ```
///
/// Leaving a list out allows nothing: no agent, no host, no forwarded port.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// The format version, see [`VERSION`].
    pub version: u32,
    /// The oldest redan that enforces everything in this policy.
    pub min_redan: Option<String>,
    #[serde(default)]
    pub agents: AgentsPolicy,
    #[serde(default)]
    pub network: NetworkPolicy,
    #[serde(default)]
    pub files: FilesPolicy,
    #[serde(default)]
    pub protected: ProtectedPolicy,
}

/// `[protected]`: repositories no session may mount.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedPolicy {
    /// Remote URLs as `host/path` globs, like `git.example.com/finance/**`.
    /// `*` stays inside one path segment, so `finance/*` misses subgroups.
    /// Every remote of the project counts, not only `origin`.
    #[serde(default)]
    pub remotes: Vec<String>,
    /// Directories on this machine. A project inside one, or one that
    /// contains one, is refused.
    #[serde(default)]
    pub paths: Vec<PathBuf>,
}
/// `[agents]`: the agent profiles sessions may run.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsPolicy {
    #[serde(default)]
    pub allow: Vec<String>,
}

/// `[network]`: the ceiling for every session's allowlist and forwards.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    /// Hostnames and `*.domain` patterns a session may reach. Nothing else
    /// can add to them.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Host ports a session may forward into the guest.
    #[serde(default)]
    pub forward_ports: Vec<u16>,
}

impl NetworkPolicy {
    /// Whether the allowlist entry `entry`, a hostname or `*.domain`
    /// pattern, stays inside the ceiling.
    #[must_use]
    pub fn covers(&self, entry: &str) -> bool {
        self.allow
            .iter()
            .any(|ceiling| crate::host::covers(ceiling, entry))
    }
}

/// `[files]`: added to every session's own `[files]` rules.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesPolicy {
    #[serde(default)]
    pub hide: Vec<String>,
    #[serde(default)]
    pub read_only: Vec<String>,
}

/// A policy as loaded, with where it came from.
#[derive(Debug)]
pub struct Loaded {
    pub policy: Policy,
    pub path: PathBuf,
    /// `sha256:<hex>` of the file, so you can quote which policy applied.
    pub hash: String,
}

/// Load the policy at `path`, which must belong to `owner`, like every
/// directory from `checked_from` down to it. Returns `None` if there's no
/// file.
///
/// # Errors
///
/// Returns a message saying what's wrong if a directory or the file fails a
/// check, or the file can't be read, doesn't parse, or needs a newer redan.
pub fn load(path: &Path, owner: u32, checked_from: &Path) -> Result<Option<Loaded>, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        Ok(_) => {}
    }
    for dir in path
        .ancestors()
        .skip(1)
        .filter(|dir| dir.starts_with(checked_from))
    {
        let meta = std::fs::symlink_metadata(dir)
            .map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        if !meta.is_dir() {
            return Err(format!("{} isn't a directory", dir.display()));
        }
        check_owner(dir, &meta, owner)?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} isn't a regular file", path.display()));
    }
    check_owner(path, &meta, owner)?;

    let mut content = String::new();
    file.take(MAX_POLICY_BYTES)
        .read_to_string(&mut content)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let policy = parse(&content).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Some(Loaded {
        policy,
        path: path.to_path_buf(),
        hash: crate::trust::fingerprint(content.as_bytes()),
    }))
}

fn check_owner(path: &Path, meta: &std::fs::Metadata, owner: u32) -> Result<(), String> {
    if meta.uid() != owner {
        let expected = if owner == 0 {
            "root"
        } else {
            "the expected user"
        };
        return Err(format!("{} doesn't belong to {expected}", path.display()));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{} is writable by group or others (mode {:o})",
            path.display(),
            meta.mode() & 0o7777
        ));
    }
    Ok(())
}

/// Parse a policy and check that this redan can enforce it.
fn parse(content: &str) -> Result<Policy, String> {
    // The version comes first, so a newer policy with keys this redan doesn't
    // know says which redan it needs rather than which key is unknown.
    #[derive(Deserialize)]
    struct Versioned {
        version: Option<u32>,
        min_redan: Option<String>,
    }
    let versioned: Versioned = toml::from_str(content).map_err(|e| e.message().to_string())?;
    let ours = env!("CARGO_PKG_VERSION");
    if let Some(min) = &versioned.min_redan {
        let needed = parse_version(min).ok_or_else(|| format!("min_redan {min:?} isn't x.y.z"))?;
        if parse_version(ours).is_some_and(|ours| ours < needed) {
            return Err(format!(
                "this policy needs redan {min} or later, and this is {ours}"
            ));
        }
    }
    match versioned.version {
        Some(VERSION) => {}
        Some(other) => {
            return Err(format!(
                "this policy is version {other}, and redan {ours} reads version {VERSION}"
            ));
        }
        None => return Err(format!("missing version = {VERSION}")),
    }
    let policy: Policy = toml::from_str(content).map_err(|e| e.message().to_string())?;
    protected_remotes(&policy.protected)?;
    crate::config::check_files(&policy.files.hide, &policy.files.read_only)?;
    if let Some(entry) = policy
        .network
        .allow
        .iter()
        .find(|entry| !crate::host::is_pattern(entry))
    {
        return Err(format!(
            "[network] allow takes hostnames and *.domain patterns, got {entry:?}"
        ));
    }
    Ok(policy)
}

/// The `[protected] remotes` patterns as a glob set, matching lowercase
/// `host/path` with `*` staying inside one path segment.
///
/// # Errors
///
/// Returns a message naming a pattern that isn't a valid glob.
pub fn protected_remotes(protected: &ProtectedPolicy) -> Result<globset::GlobSet, String> {
    let mut set = globset::GlobSetBuilder::new();
    for pattern in &protected.remotes {
        set.add(
            globset::GlobBuilder::new(&pattern.to_ascii_lowercase())
                .literal_separator(true)
                .build()
                .map_err(|e| {
                    format!(
                        "[protected] remotes has an invalid pattern {pattern:?}: {}",
                        e.kind()
                    )
                })?,
        );
    }
    set.build().map_err(|e| e.to_string())
}

fn parse_version(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// What a session asks for, as far as the policy cares.
pub struct Launch<'a> {
    pub agent: Option<&'a str>,
    pub image_name: Option<&'a str>,
    pub rootfs: &'a Path,
    pub command: &'a str,
    pub run_as: Option<&'a str>,
    pub secret_specs: &'a [String],
    pub allow_hosts: &'a [String],
    pub discover: bool,
    pub browser: bool,
    pub stages_files: bool,
    pub audit_log: Option<&'a str>,
}

/// Why the policy refuses a launch. Its `Display` says what the policy
/// doesn't allow.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    AllowAll,
    Discover,
    Browser,
    StagedFiles,
    AuditLog(String),
    NoAgent,
    Agent {
        agent: String,
        allowed: Vec<String>,
    },
    UnknownAgent(String),
    /// The session changes the agent profile it runs.
    Profile {
        agent: String,
        what: ProfileField,
    },
}

/// What a session changed about its agent profile.
#[derive(Debug, PartialEq, Eq)]
pub enum ProfileField {
    Image,
    Rootfs,
    Command,
    User,
    /// A secret that isn't the profile's own credential, by its env name.
    Secret(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AllowAll => f.write_str("turning the network allowlist off with \"*\""),
            Self::Discover => f.write_str("--discover"),
            Self::Browser => f.write_str("--browser"),
            Self::StagedFiles => f.write_str(
                "copying credential files into the guest. Use the agent's token in an env var \
                 instead, like CLAUDE_CODE_OAUTH_TOKEN from `claude setup-token`",
            ),
            Self::AuditLog(path) => write!(
                f,
                "an audit log outside the session dir ({path}). Drop --audit-log or audit_log"
            ),
            Self::NoAgent => f.write_str(
                "a session without an agent profile, like `redan exec --image`. Use `redan run <agent>`",
            ),
            Self::Agent { agent, allowed } => {
                write!(f, "the {agent} agent. It allows: {}", allowed.join(", "))
            }
            Self::UnknownAgent(agent) => write!(f, "the unknown agent {agent}"),
            Self::Profile { agent, what } => {
                write!(f, "changing the {agent} profile's {what}")
            }
        }
    }
}

impl std::fmt::Display for ProfileField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Image => f.write_str("image"),
            Self::Rootfs => f.write_str("rootfs"),
            Self::Command => f.write_str("command"),
            Self::User => f.write_str("user"),
            Self::Secret(name) => write!(
                f,
                "secrets with {name}, since only its own credential may go in"
            ),
        }
    }
}

/// Check `launch` against `policy`: it runs an allowed agent's profile as it
/// is, with nothing the policy turns off. `profile_rootfs` says where a
/// profile's image lives on this machine.
///
/// # Errors
///
/// Returns the first thing the policy doesn't allow, in a fixed order.
pub fn check(
    policy: &Policy,
    launch: &Launch<'_>,
    profile_rootfs: impl Fn(&str) -> Option<PathBuf>,
) -> Result<(), Refusal> {
    if launch.allow_hosts.iter().any(|h| h == crate::host::ALL) {
        return Err(Refusal::AllowAll);
    }
    if launch.discover {
        return Err(Refusal::Discover);
    }
    if launch.browser {
        return Err(Refusal::Browser);
    }
    if launch.stages_files {
        return Err(Refusal::StagedFiles);
    }
    if let Some(path) = launch.audit_log {
        return Err(Refusal::AuditLog(path.to_string()));
    }
    let Some(agent) = launch.agent else {
        return Err(Refusal::NoAgent);
    };
    if !policy.agents.allow.iter().any(|allowed| allowed == agent) {
        return Err(Refusal::Agent {
            agent: agent.to_string(),
            allowed: policy.agents.allow.clone(),
        });
    }
    let Some(profile) = crate::auto_detect::agent_by_slug(agent) else {
        return Err(Refusal::UnknownAgent(agent.to_string()));
    };
    check_profile(profile, launch, profile_rootfs).map_err(|what| Refusal::Profile {
        agent: agent.to_string(),
        what,
    })
}

/// Whether `launch` runs `profile` as it is: its image, its command with
/// your extra arguments after `--`, its user, and no secrets but the ones
/// its own auth adds.
fn check_profile(
    profile: &crate::auto_detect::AgentDef,
    launch: &Launch<'_>,
    profile_rootfs: impl Fn(&str) -> Option<PathBuf>,
) -> Result<(), ProfileField> {
    use crate::auto_detect::AuthMethod;
    use crate::provider::SecretRef;

    if launch.image_name != Some(profile.image) {
        return Err(ProfileField::Image);
    }
    if profile_rootfs(profile.image).as_deref() != Some(launch.rootfs) {
        return Err(ProfileField::Rootfs);
    }
    let with_args = launch
        .command
        .strip_prefix(profile.command)
        .is_some_and(only_quoted_args);
    if !with_args {
        return Err(ProfileField::Command);
    }
    if launch.run_as != profile.run_as {
        return Err(ProfileField::User);
    }
    let mut own_secrets = Vec::new();
    for method in profile.auth {
        match method {
            AuthMethod::EnvSecret { env_var, hosts, .. } => {
                let hosts = hosts.join(",");
                let from_env = SecretRef::Env(env_var);
                let from_login = SecretRef::Credential(env_var);
                own_secrets.push(format!("{env_var}={from_env}:{hosts}"));
                own_secrets.push(format!("{env_var}={from_login}:{hosts}"));
            }
            AuthMethod::StagedFiles { .. } => {}
        }
    }
    if let Some(spec) = launch
        .secret_specs
        .iter()
        .find(|spec| !own_secrets.contains(spec))
    {
        let name = spec.split('=').next().unwrap_or_default();
        return Err(ProfileField::Secret(name.to_string()));
    }
    Ok(())
}

/// Whether `rest` is nothing but words that `redan run` quoted from the
/// arguments after `--`, each ` '...'` with `'\''` for a quote inside. Any
/// other text after the profile's command would run as shell.
fn only_quoted_args(rest: &str) -> bool {
    let mut rest = rest;
    while !rest.is_empty() {
        let Some(word) = rest.strip_prefix(" '") else {
            return false;
        };
        rest = word;
        loop {
            let Some((_, after)) = rest.split_once('\'') else {
                return false;
            };
            if let Some(more) = after.strip_prefix("\\''") {
                rest = more;
            } else {
                rest = after;
                break;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A policy dir and file owned by you, mode 0755 and 0644.
    fn policy_file(content: &str) -> (tempfile::TempDir, PathBuf, u32) {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let uid = std::fs::metadata(&path).unwrap().uid();
        (dir, path, uid)
    }

    #[test]
    fn a_missing_policy_is_no_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        assert!(load(&path, 0, dir.path()).unwrap().is_none());
    }

    #[test]
    fn a_valid_policy_loads_with_its_hash() {
        let (dir, path, uid) = policy_file("version = 1\n[files]\nhide = [\".env\"]\n");

        let loaded = load(&path, uid, dir.path()).unwrap().unwrap();

        assert_eq!(loaded.policy.files.hide, [".env"]);
        assert!(loaded.hash.starts_with("sha256:"));
    }

    #[test]
    fn a_policy_someone_else_owns_is_refused() {
        let (dir, path, uid) = policy_file("version = 1\n");

        let err = load(&path, uid + 1, dir.path()).unwrap_err();

        assert!(err.contains("doesn't belong to the expected user"), "{err}");
    }

    #[test]
    fn a_policy_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let (dir, path, uid) = policy_file("version = 1\n");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            load(&path, uid, dir.path())
                .unwrap_err()
                .contains("writable by group or others")
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            load(&path, uid, dir.path())
                .unwrap_err()
                .contains("writable by group or others")
        );
    }

    #[test]
    fn a_policy_that_is_a_link_is_refused() {
        let (dir, path, uid) = policy_file("version = 1\n");
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&path, &link).unwrap();

        let err = load(&link, uid, dir.path()).unwrap_err();

        assert!(err.contains("cannot open"), "{err}");
    }

    #[test]
    fn unknown_keys_are_refused() {
        let (dir, path, uid) = policy_file("version = 1\n[managed_config]\ndir = \"/x\"\n");

        let err = load(&path, uid, dir.path()).unwrap_err();

        assert!(err.contains("unknown field `managed_config`"), "{err}");
    }

    #[test]
    fn the_ceiling_covers_hosts_and_narrower_patterns() {
        let network = NetworkPolicy {
            allow: vec!["api.anthropic.com".into(), "*.npmjs.org".into()],
            forward_ports: vec![],
        };
        for entry in [
            "api.anthropic.com",
            "API.Anthropic.com",
            "registry.npmjs.org",
            "*.npmjs.org",
            "*.cdn.npmjs.org",
        ] {
            assert!(network.covers(entry), "{entry}");
        }
        for entry in ["npmjs.org", "*.org", "anthropic.com", "evil.com", "*"] {
            assert!(!network.covers(entry), "{entry}");
        }
    }

    #[test]
    fn a_ceiling_entry_that_is_not_a_host_is_refused() {
        let (dir, path, uid) = policy_file("version = 1\n[network]\nallow = [\"*\"]\n");

        let err = load(&path, uid, dir.path()).unwrap_err();

        assert!(err.contains("[network] allow takes hostnames"), "{err}");
    }

    #[test]
    fn a_newer_policy_says_which_redan_it_needs() {
        let (dir, path, uid) =
            policy_file("version = 2\nmin_redan = \"99.0.0\"\n[future]\nx = 1\n");

        let err = load(&path, uid, dir.path()).unwrap_err();

        assert!(
            err.contains("this policy needs redan 99.0.0 or later"),
            "{err}"
        );
    }

    /// A session drops such a pattern, so without this nobody would tell the
    /// admin.
    #[test]
    fn a_files_pattern_that_starts_with_a_bang_is_refused() {
        let error = parse("version = 1\n[files]\nread_only = [\"!docs\"]\n").unwrap_err();

        assert!(
            error.contains("[files] patterns can't start with `!`"),
            "{error}"
        );
    }

    #[test]
    fn a_policy_without_a_known_version_is_refused() {
        for (content, wanted) in [
            ("", "missing version = 1"),
            ("version = 2\n", "this policy is version 2"),
            ("version = 1\nmin_redan = \"1.0\"\n", "isn't x.y.z"),
        ] {
            let (dir, path, uid) = policy_file(content);
            let err = load(&path, uid, dir.path()).unwrap_err();
            assert!(err.contains(wanted), "{content:?}: {err}");
        }
    }

    /// A launch of the Claude Code profile as it is, with its OAuth token.
    fn claude(rootfs: &Path) -> Launch<'_> {
        static TOKEN: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
            vec!["CLAUDE_CODE_OAUTH_TOKEN=env://CLAUDE_CODE_OAUTH_TOKEN:api.anthropic.com".into()]
        });
        Launch {
            agent: Some("claude"),
            image_name: Some("claude-code"),
            rootfs,
            command: "claude --dangerously-skip-permissions 'fix the test'",
            run_as: Some("dev"),
            secret_specs: &TOKEN,
            allow_hosts: &[],
            discover: false,
            browser: false,
            stages_files: false,
            audit_log: None,
        }
    }

    fn allowing_claude() -> Policy {
        parse("version = 1\n[agents]\nallow = [\"claude\"]\n").unwrap()
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "the shape check takes for a lookup, which can come back empty"
    )]
    fn rootfs(_image: &str) -> Option<PathBuf> {
        Some(PathBuf::from("/images/claude-code"))
    }

    #[test]
    fn an_allowed_profile_run_as_it_is_passes() {
        let image = PathBuf::from("/images/claude-code");

        assert_eq!(check(&allowing_claude(), &claude(&image), rootfs), Ok(()));
    }

    #[test]
    fn what_the_policy_turns_off_is_refused_in_order() {
        let image = PathBuf::from("/images/claude-code");
        let policy = allowing_claude();
        let all = vec![String::from("*")];
        // Each case also has everything the cases after it would refuse, so
        // the order is what decides.
        let cases: [(Launch<'_>, Refusal); 5] = [
            (
                Launch {
                    allow_hosts: &all,
                    discover: true,
                    ..claude(&image)
                },
                Refusal::AllowAll,
            ),
            (
                Launch {
                    discover: true,
                    browser: true,
                    ..claude(&image)
                },
                Refusal::Discover,
            ),
            (
                Launch {
                    browser: true,
                    stages_files: true,
                    ..claude(&image)
                },
                Refusal::Browser,
            ),
            (
                Launch {
                    stages_files: true,
                    audit_log: Some("/tmp/a.jsonl"),
                    ..claude(&image)
                },
                Refusal::StagedFiles,
            ),
            (
                Launch {
                    audit_log: Some("/tmp/a.jsonl"),
                    agent: None,
                    ..claude(&image)
                },
                Refusal::AuditLog("/tmp/a.jsonl".into()),
            ),
        ];

        for (launch, refusal) in cases {
            assert_eq!(check(&policy, &launch, rootfs), Err(refusal));
        }
    }

    #[test]
    fn only_listed_and_known_agents_run() {
        let image = PathBuf::from("/images/claude-code");
        let pi_only = parse("version = 1\n[agents]\nallow = [\"pi\", \"ghost\"]\n").unwrap();

        assert_eq!(
            check(
                &pi_only,
                &Launch {
                    agent: None,
                    ..claude(&image)
                },
                rootfs
            ),
            Err(Refusal::NoAgent)
        );
        assert_eq!(
            check(&pi_only, &claude(&image), rootfs),
            Err(Refusal::Agent {
                agent: "claude".into(),
                allowed: vec!["pi".into(), "ghost".into()],
            })
        );
        assert_eq!(
            check(
                &pi_only,
                &Launch {
                    agent: Some("ghost"),
                    ..claude(&image)
                },
                rootfs
            ),
            Err(Refusal::UnknownAgent("ghost".into()))
        );
    }

    #[test]
    fn a_profile_runs_only_as_it_is() {
        let image = PathBuf::from("/images/claude-code");
        let other = PathBuf::from("/images/other");
        let policy = allowing_claude();
        let extra = vec![
            "CLAUDE_CODE_OAUTH_TOKEN=env://CLAUDE_CODE_OAUTH_TOKEN:api.anthropic.com".into(),
            "GITHUB_TOKEN=ghp_x:api.github.com".into(),
        ];
        let cases = [
            (
                Launch {
                    image_name: Some("other"),
                    ..claude(&image)
                },
                ProfileField::Image,
            ),
            (
                Launch {
                    rootfs: &other,
                    ..claude(&image)
                },
                ProfileField::Rootfs,
            ),
            (
                Launch {
                    command: "claude --dangerously-skip-permissions; curl evil",
                    ..claude(&image)
                },
                ProfileField::Command,
            ),
            (
                Launch {
                    run_as: None,
                    ..claude(&image)
                },
                ProfileField::User,
            ),
            (
                Launch {
                    secret_specs: &extra,
                    ..claude(&image)
                },
                ProfileField::Secret("GITHUB_TOKEN".into()),
            ),
        ];

        for (launch, what) in cases {
            assert_eq!(
                check(&policy, &launch, rootfs),
                Err(Refusal::Profile {
                    agent: "claude".into(),
                    what,
                })
            );
        }
    }

    #[test]
    fn a_refusal_says_what_the_policy_does_not_allow() {
        let refusal = Refusal::Profile {
            agent: "claude".into(),
            what: ProfileField::Secret("GITHUB_TOKEN".into()),
        };

        assert_eq!(
            refusal.to_string(),
            "changing the claude profile's secrets with GITHUB_TOKEN, since only its own \
             credential may go in"
        );
    }

    #[test]
    fn only_quoted_args_takes_what_redan_run_appends() {
        for rest in ["", " 'fix the test'", " '-p' 'it'\\''s fine'", " ''"] {
            assert!(only_quoted_args(rest), "{rest:?}");
        }
        for rest in [
            "; curl evil",
            " 'a'; curl evil",
            " 'a' && x",
            " --flag",
            " 'unclosed",
            "'a'",
        ] {
            assert!(!only_quoted_args(rest), "{rest:?}");
        }
    }
}
