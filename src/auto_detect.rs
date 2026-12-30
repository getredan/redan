//! Zero-config auto-detection for `redan exec`.
//!
//! When no `redan.toml` exists and no CLI flags are given, redan probes the
//! environment for known coding agents and builds a sandboxed Config
//! automatically.
//!
//! Each agent is defined as a static `AgentDef` with its auth methods, required
//! hosts, and runtime settings. Adding support for a new agent means adding a
//! new entry to `AGENTS`; the detection and config-building logic is generic.

use std::path::{Path, PathBuf};

use crate::config::{Config, MountConfig, NetworkConfig, SecretConfig};
use crate::dirs::Dirs;
use crate::image;
use crate::provider::SecretRef;

// ---------------------------------------------------------------------------
// Agent registry
// ---------------------------------------------------------------------------

/// All known agents, ordered by detection priority.
/// `detect()` returns the first match; `detect_all()` returns every match
/// (for a future interactive picker).
#[cfg(not(feature = "test-support"))]
static AGENTS: &[&AgentDef] = &[&CLAUDE_CODE, &PI, &OPENCODE];

/// `test-support` builds add [`TEST_AGENT`].
#[cfg(feature = "test-support")]
static AGENTS: &[&AgentDef] = &[&CLAUDE_CODE, &PI, &OPENCODE, &TEST_AGENT];

/// A shell on the `test` image, so the end-to-end tests can run agent
/// sessions, which an admin policy requires, without an agent's image.
/// `redan run test -- -c '<script>'` runs the script.
#[cfg(feature = "test-support")]
static TEST_AGENT: AgentDef = AgentDef {
    slug: "test",
    name: "Test agent",
    image: "test",
    command: "/bin/sh",
    hosts: &[],
    interactive: false,
    timeout_secs: 120,
    run_as: None,
    guest_env: &[],
    primary_env: "REDAN_TEST_AGENT_TOKEN",
    auth: &[
        AuthMethod::EnvSecret {
            env_var: "REDAN_TEST_AGENT_TOKEN",
            hosts: &["api.fake.test"],
            guest_env: &[],
        },
        AuthMethod::StagedFiles {
            dir: ".redan-test-agent",
            probe: "token",
            files: &["token"],
            guest_dir: "/root/.redan-test-agent",
            hosts: &[],
            guest_env: &[],
        },
    ],
};

static CLAUDE_CODE: AgentDef = AgentDef {
    slug: "claude",
    name: "Claude Code",
    image: "claude-code",
    command: "claude --dangerously-skip-permissions",
    // No telemetry or error-reporting hosts: `guest_env` turns those off.
    hosts: &["api.anthropic.com", "platform.claude.com"],
    interactive: true,
    timeout_secs: 3600,
    run_as: Some("dev"),
    guest_env: &[
        ("HOME", "/home/dev"),
        ("NODE_PATH", "/opt/agent/node_modules"),
        // Telemetry, error reporting, the autoupdater and the bug command,
        // see https://docs.anthropic.com/en/docs/claude-code/settings#environment-variables
        ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
    ],
    // ANTHROPIC_API_KEY first to match Claude Code's own auth precedence
    // (API key over OAuth token). CLAUDE_CODE_OAUTH_TOKEN is the reliable
    // subscription path for sandboxes: a 1-year token from `claude
    // setup-token`. Both beat staging .credentials.json, which goes stale.
    primary_env: "CLAUDE_CODE_OAUTH_TOKEN",
    auth: &[
        AuthMethod::EnvSecret {
            env_var: "ANTHROPIC_API_KEY",
            hosts: &["api.anthropic.com"],
            guest_env: &[("CLAUDE_CONFIG_DIR", "/home/dev/.claude")],
        },
        AuthMethod::EnvSecret {
            env_var: "CLAUDE_CODE_OAUTH_TOKEN",
            hosts: &["api.anthropic.com"],
            guest_env: &[("CLAUDE_CONFIG_DIR", "/home/dev/.claude")],
        },
        AuthMethod::StagedFiles {
            dir: ".claude",
            probe: ".credentials.json",
            files: &[".credentials.json"],
            guest_dir: "/home/dev/.claude",
            hosts: &["auth.anthropic.com", "console.anthropic.com"],
            guest_env: &[("CLAUDE_CONFIG_DIR", "/home/dev/.claude")],
        },
    ],
};

static PI: AgentDef = AgentDef {
    slug: "pi",
    name: "Pi",
    image: "pi",
    command: "pi",
    hosts: &["api.anthropic.com"],
    interactive: true,
    timeout_secs: 3600,
    run_as: Some("dev"),
    guest_env: &[
        ("HOME", "/home/dev"),
        ("NODE_PATH", "/opt/agent/node_modules"),
    ],
    primary_env: "ANTHROPIC_API_KEY",
    auth: &[
        AuthMethod::EnvSecret {
            env_var: "ANTHROPIC_API_KEY",
            hosts: &["api.anthropic.com"],
            guest_env: &[],
        },
        AuthMethod::StagedFiles {
            dir: ".pi/agent",
            probe: "auth.json",
            files: &["auth.json", "settings.json", "models.json"],
            guest_dir: "/home/dev/.pi/agent",
            hosts: &[],
            guest_env: &[],
        },
    ],
};

static OPENCODE: AgentDef = AgentDef {
    slug: "opencode",
    name: "opencode",
    image: "opencode",
    command: "opencode",
    hosts: &["api.anthropic.com"],
    interactive: true,
    timeout_secs: 3600,
    run_as: Some("dev"),
    guest_env: &[
        ("HOME", "/home/dev"),
        ("NODE_PATH", "/opt/agent/node_modules"),
        // Without these opencode fetches its model list from
        // models.opencode.ai, checks for updates and downloads language
        // servers. It falls back to the model list it ships with. It still
        // tries to install its plugin package from registry.npmjs.org into
        // ~/.config/opencode at start, and runs without it when the proxy
        // refuses.
        ("OPENCODE_DISABLE_AUTOUPDATE", "1"),
        ("OPENCODE_DISABLE_MODELS_FETCH", "1"),
        ("OPENCODE_DISABLE_LSP_DOWNLOAD", "1"),
    ],
    primary_env: "ANTHROPIC_API_KEY",
    auth: &[AuthMethod::EnvSecret {
        env_var: "ANTHROPIC_API_KEY",
        hosts: &["api.anthropic.com"],
        guest_env: &[],
    }],
};

// ---------------------------------------------------------------------------
// Agent definition types
// ---------------------------------------------------------------------------

/// A coding agent that redan can auto-detect and sandbox.
pub struct AgentDef {
    /// Short, stable identifier for `redan run <slug>` (e.g. "claude").
    pub slug: &'static str,
    pub name: &'static str,
    pub image: &'static str,
    pub command: &'static str,
    /// Network hosts the agent needs to reach.
    pub hosts: &'static [&'static str],
    pub interactive: bool,
    pub timeout_secs: u64,
    /// Run the user command as this OS user (via `runuser`).
    /// None means run as root (libkrun default).
    pub run_as: Option<&'static str>,
    /// Extra guest env vars (set regardless of auth method).
    pub guest_env: &'static [(&'static str, &'static str)],
    /// The `EnvSecret` that `redan login <slug>` stores by default.
    pub primary_env: &'static str,
    /// Credential supply methods, in priority order. The first method
    /// whose source is present (env var set, probe file exists) is used.
    pub auth: &'static [AuthMethod],
}

/// One way to supply an agent's credential.
pub enum AuthMethod {
    /// A host env var injected as a redan secret. The real value never
    /// enters the guest: a placeholder is set inside, the proxy swaps in
    /// the real value for requests to `hosts` and scrubs it from
    /// responses. Present when the env var is set to a non-empty value.
    /// Covers API keys (`ANTHROPIC_API_KEY`) and long-lived OAuth tokens
    /// (`CLAUDE_CODE_OAUTH_TOKEN` from `claude setup-token`).
    EnvSecret {
        env_var: &'static str,
        /// Hosts the secret is injected into (and allowed).
        hosts: &'static [&'static str],
        /// Guest env vars to set when this method is used.
        guest_env: &'static [(&'static str, &'static str)],
    },
    /// Credential files staged from `$HOME/dir` into the guest rootfs
    /// (same pattern as CA cert install). The real files enter the guest
    /// as plaintext. Present when `probe` exists under `$HOME/dir`.
    StagedFiles {
        /// Config dir relative to `$HOME` (e.g. `.claude`).
        dir: &'static str,
        /// File whose existence signals this method applies.
        probe: &'static str,
        /// Files to stage from `dir`. Empty stages just `probe`.
        files: &'static [&'static str],
        /// Guest directory to stage files into.
        guest_dir: &'static str,
        /// Extra hosts to allow (e.g. token-exchange endpoints).
        hosts: &'static [&'static str],
        /// Guest env vars to set when this method is used.
        guest_env: &'static [(&'static str, &'static str)],
    },
}

// ---------------------------------------------------------------------------
// Detection result types
// ---------------------------------------------------------------------------

/// Result of auto-detection: a Config plus messages about what was detected.
pub struct AutoDetected {
    /// The agent profile's slug, like `claude`.
    pub agent: &'static str,
    pub config: Config,
    /// Human-readable lines describing what was detected and chosen.
    pub messages: Vec<String>,
    /// Whether the agent's image needs to be built first.
    pub needs_image_build: bool,
    /// Run the user command as this OS user (via `runuser`).
    pub run_as: Option<&'static str>,
    /// Hosts of the project's git remotes. The caller decides whether to
    /// allow them, since an admin policy doesn't add them.
    pub git_hosts: Vec<String>,
    /// Files to stage into the guest rootfs before boot.
    /// Each entry: (`host_path`, `guest_dir`, `filename`)
    pub stage_files: Vec<(PathBuf, String, String)>,
}

/// A detected agent with its resolved auth method.
pub struct DetectedAgent {
    pub agent: &'static AgentDef,
    pub auth: ResolvedAuth,
    pub image_exists: bool,
}

/// The auth method that resolved against the environment.
pub struct ResolvedAuth {
    pub method: &'static AuthMethod,
    /// For `StagedFiles`, the host dir the probe was found in.
    pub host_dir: Option<PathBuf>,
    /// For `EnvSecret`, the value comes from the credential `redan login`
    /// stored instead of the env var.
    pub stored: bool,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Auto-detect: return a Config for the first detected agent.
#[must_use]
pub fn detect(dirs: &Dirs) -> Option<AutoDetected> {
    detect_all(dirs)
        .into_iter()
        .next()
        .map(|d| build_config(&d))
}

/// Detect all agents whose auth requirements are satisfied.
/// Returns them in registry order (highest priority first).
#[must_use]
pub fn detect_all(dirs: &Dirs) -> Vec<DetectedAgent> {
    AGENTS
        .iter()
        .filter_map(|&agent| detect_one(agent, dirs))
        .collect()
}

/// Look up an agent by its `redan run` slug (e.g. "claude", "pi").
#[must_use]
pub fn agent_by_slug(slug: &str) -> Option<&'static AgentDef> {
    AGENTS.iter().find(|a| a.slug == slug).copied()
}

/// All known agent slugs, in registry order.
#[must_use]
pub fn agent_slugs() -> Vec<&'static str> {
    AGENTS.iter().map(|a| a.slug).collect()
}

/// Why [`resolve_by_slug`] could not produce a Config.
pub enum ResolveError {
    /// No agent registered under that slug.
    Unknown,
    /// The agent exists but its auth requirements aren't met.
    NoAuth(&'static AgentDef),
}

/// Resolve a single named agent, probing its auth against the environment.
/// This is the `redan run <slug>` entry point: unlike [`detect`], the agent
/// is chosen explicitly rather than by registry priority.
///
/// # Errors
///
/// Returns [`ResolveError::Unknown`] if no agent is registered under `slug`,
/// and [`ResolveError::NoAuth`] if the agent exists but none of its auth
/// methods is satisfied by the current environment.
pub fn resolve_by_slug(slug: &str, dirs: &Dirs) -> Result<AutoDetected, ResolveError> {
    let agent = agent_by_slug(slug).ok_or(ResolveError::Unknown)?;
    let detected = detect_one(agent, dirs).ok_or(ResolveError::NoAuth(agent))?;
    Ok(build_config(&detected))
}

/// Probe a single agent's auth requirements against the current environment.
fn detect_one(agent: &'static AgentDef, dirs: &Dirs) -> Option<DetectedAgent> {
    let auth = resolve_auth(agent, |var| std::env::var(var).ok(), Some(dirs.home()))?;
    Some(DetectedAgent {
        agent,
        auth,
        image_exists: image_exists(agent.image, dirs),
    })
}

/// The agent's first available auth method. Any `EnvSecret` whose env var
/// is set to a non-empty value comes first, so a variable you export wins
/// over everything stored. After that, in the profile's order, an
/// `EnvSecret` that `redan login` stored a credential for or a
/// `StagedFiles` whose probe file exists under `$HOME`. `env` reads an env
/// var and `home` is `$HOME` (both injected in tests).
fn resolve_auth(
    agent: &'static AgentDef,
    env: impl Fn(&str) -> Option<String>,
    home: Option<&Path>,
) -> Option<ResolvedAuth> {
    for method in agent.auth {
        if let AuthMethod::EnvSecret { env_var, .. } = method
            && env(env_var).is_some_and(|v| !v.trim().is_empty())
        {
            return Some(ResolvedAuth {
                method,
                host_dir: None,
                stored: false,
            });
        }
    }
    // A stored credential and a staged file are both found under `$HOME`.
    let home = home?;
    for method in agent.auth {
        match method {
            AuthMethod::EnvSecret { env_var, .. } => {
                if crate::provider::credentials_dir(home)
                    .join(env_var)
                    .exists()
                {
                    return Some(ResolvedAuth {
                        method,
                        host_dir: None,
                        stored: true,
                    });
                }
            }
            AuthMethod::StagedFiles { dir, probe, .. } => {
                let dir = home.join(dir);
                if dir.join(probe).is_file() {
                    return Some(ResolvedAuth {
                        method,
                        host_dir: Some(dir),
                        stored: false,
                    });
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// CLI flag detection (unchanged)
// ---------------------------------------------------------------------------

/// Config-level fields from CLI that indicate the user wants manual control
/// (not auto-detect). Mode flags like --detach and --name are excluded;
/// they modify how the session runs, not what it runs.
pub struct ExecFlags<'a> {
    pub image: &'a Option<String>,
    pub rootfs: &'a Option<String>,
    pub command: &'a Option<String>,
    pub secrets: &'a [String],
    pub secret_file: &'a Option<String>,
    pub mounts: &'a [String],
    pub discover: bool,
}

#[must_use]
pub const fn has_explicit_flags(f: &ExecFlags<'_>) -> bool {
    f.image.is_some()
        || f.rootfs.is_some()
        || f.command.is_some()
        || !f.secrets.is_empty()
        || f.secret_file.is_some()
        || !f.mounts.is_empty()
        || f.discover
}

// ---------------------------------------------------------------------------
// Internal: probing and config building
// ---------------------------------------------------------------------------

fn apply_auth(
    auth: &ResolvedAuth,
    config: &mut Config,
    messages: &mut Vec<String>,
    stage_files: &mut Vec<(PathBuf, String, String)>,
    allow: &mut Vec<String>,
) {
    match auth.method {
        AuthMethod::EnvSecret {
            env_var,
            hosts,
            guest_env,
        } => {
            let (source, value) = if auth.stored {
                (" (from redan login)", SecretRef::Credential(env_var))
            } else {
                ("", SecretRef::Env(env_var))
            };
            messages.push(format!(
                "Injecting {env_var}{source} for {}",
                hosts.join(", ")
            ));
            config.secrets.insert(
                (*env_var).into(),
                SecretConfig {
                    value: value.to_string(),
                    hosts: hosts.iter().map(|&h| h.into()).collect(),
                },
            );
            for &(key, val) in *guest_env {
                config.env.insert(key.into(), val.into());
            }
        }
        AuthMethod::StagedFiles {
            probe,
            files,
            guest_dir,
            hosts,
            guest_env,
            ..
        } => {
            // host_dir is set by resolve_auth for StagedFiles.
            let Some(host_dir) = auth.host_dir.as_ref() else {
                return;
            };
            let to_stage: Vec<&str> = if files.is_empty() {
                vec![probe]
            } else {
                files.to_vec()
            };
            for filename in to_stage {
                let host_path = host_dir.join(filename);
                if host_path.is_file() {
                    messages.push(format!(
                        "Staging {} → {guest_dir}/{filename}",
                        host_path.display()
                    ));
                    stage_files.push((host_path, (*guest_dir).into(), filename.into()));
                }
            }
            for &(key, val) in *guest_env {
                config.env.insert(key.into(), val.into());
            }
            for &host in *hosts {
                allow.push(host.to_string());
            }
        }
    }
}

/// Turn a detected agent into a ready-to-use Config.
fn build_config(detected: &DetectedAgent) -> AutoDetected {
    let agent = detected.agent;
    let mut messages = Vec::new();
    let mut stage_files: Vec<(PathBuf, String, String)> = Vec::new();
    let needs_image_build = !detected.image_exists;

    if detected.image_exists {
        messages.push(format!("Using image: {}", agent.image));
    } else {
        messages.push(format!(
            "Image {} not found, will build from bundled Dockerfile",
            agent.image
        ));
    }

    let mut config = Config {
        image: Some(agent.image.into()),
        command: Some(agent.command.into()),
        interactive: Some(agent.interactive),
        timeout: Some(agent.timeout_secs),
        ..Config::default()
    };

    let mut allow: Vec<String> = agent.hosts.iter().map(|&h| h.to_string()).collect();

    for &(key, val) in agent.guest_env {
        config.env.insert(key.into(), val.into());
    }

    apply_auth(
        &detected.auth,
        &mut config,
        &mut messages,
        &mut stage_files,
        &mut allow,
    );

    config.network = NetworkConfig {
        allow,
        ..NetworkConfig::default()
    };

    config.mount.insert(
        "workspace".into(),
        MountConfig {
            source: ".".into(),
            target: Some("/workspace".into()),
            read_only: false,
        },
    );
    messages.push("Mounting current directory → /workspace".into());

    AutoDetected {
        agent: agent.slug,
        git_hosts: git_remote_hosts(),
        config,
        messages,
        needs_image_build,
        run_as: agent.run_as,
        stage_files,
    }
}

fn image_exists(name: &str, dirs: &Dirs) -> bool {
    image::image_path(name, dirs).is_ok_and(|p| p.exists())
}

/// The hosts of the current directory's git remotes, read the way the
/// policy reads them.
fn git_remote_hosts() -> Vec<String> {
    let mut hosts: Vec<String> = crate::project::remote_urls(Path::new("."))
        .unwrap_or_default()
        .iter()
        .filter_map(|url| host_from_remote_url(url))
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// Extract hostname from a git remote URL.
/// Handles HTTPS, HTTP, ssh://, and SCP-style (git@host:path) formats.
///
/// Returns `None` for anything that isn't a plain hostname. The guest can
/// edit `.git/config` through the workspace mount, and a remote like
/// `https://*/repo.git` would otherwise turn the allowlist off for the next
/// session.
fn host_from_remote_url(url: &str) -> Option<String> {
    remote_url_host(url).filter(|host| crate::host::is_name(host))
}

fn remote_url_host(url: &str) -> Option<String> {
    let after_scheme = ["ssh://", "https://", "http://"]
        .iter()
        .find_map(|scheme| url.strip_prefix(scheme));
    if let Some(rest) = after_scheme {
        // scheme://[user[:password]@]host[:port]/path
        let authority = rest.split('/').next()?;
        let host_and_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        return host_and_port.split(':').next().map(String::from);
    }
    // Any other scheme (file://, git://) isn't reachable through redan.
    if url.contains("://") {
        return None;
    }
    // SCP style: [user@]host:path. The host ends at the first `:`, and only
    // an `@` before it ends a user part.
    let (user_and_host, _path) = url.split_once(':')?;
    let host = user_and_host
        .rsplit_once('@')
        .map_or(user_and_host, |(_, host)| host);
    Some(host.to_string())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a `DetectedAgent` from a fake env lookup + home (test helper).
    fn detect(
        agent: &'static AgentDef,
        env: impl Fn(&str) -> Option<String>,
        home: Option<&Path>,
        image_exists: bool,
    ) -> Option<DetectedAgent> {
        resolve_auth(agent, env, home).map(|auth| DetectedAgent {
            agent,
            auth,
            image_exists,
        })
    }

    /// An env lookup returning `val` for `name` and nothing else.
    fn only(name: &'static str, val: &'static str) -> impl Fn(&str) -> Option<String> {
        move |var| {
            if var == name {
                Some(val.to_string())
            } else {
                None
            }
        }
    }

    /// The env var of a resolved `EnvSecret` method, if any.
    fn resolved_env_var(r: &ResolvedAuth) -> Option<&'static str> {
        match r.method {
            AuthMethod::EnvSecret { env_var, .. } => Some(env_var),
            AuthMethod::StagedFiles { .. } => None,
        }
    }

    #[test]
    fn detect_api_key_produces_correct_config() {
        let detected = detect(
            &CLAUDE_CODE,
            only("ANTHROPIC_API_KEY", "sk-ant-test123"),
            None,
            true,
        )
        .expect("should detect via API key");
        assert!(matches!(detected.auth.method, AuthMethod::EnvSecret { .. }));

        let auto = build_config(&detected);
        assert_eq!(auto.config.image.as_deref(), Some("claude-code"));
        assert!(auto.config.command.as_deref().unwrap().contains("claude"));
        assert_eq!(auto.config.interactive, Some(true));
        assert_eq!(auto.run_as, Some("dev"));
        assert_eq!(
            auto.config.env.get("HOME").map(String::as_str),
            Some("/home/dev")
        );

        let secret = auto.config.secrets.get("ANTHROPIC_API_KEY").unwrap();
        assert_eq!(secret.value, "env://ANTHROPIC_API_KEY");
        assert_eq!(secret.hosts, vec!["api.anthropic.com"]);

        assert!(
            auto.config
                .network
                .allow
                .contains(&"api.anthropic.com".to_string())
        );
        for telemetry in ["statsig.anthropic.com", "sentry.io"] {
            assert!(
                !auto.config.network.allow.contains(&telemetry.to_string()),
                "{telemetry}"
            );
        }
        assert_eq!(
            auto.config
                .env
                .get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
                .map(String::as_str),
            Some("1")
        );

        assert_eq!(
            auto.config.env.get("CLAUDE_CONFIG_DIR").map(String::as_str),
            Some("/home/dev/.claude")
        );

        assert!(auto.config.mount.contains_key("workspace"));
        assert!(
            auto.messages
                .iter()
                .any(|m| m.contains("ANTHROPIC_API_KEY"))
        );
    }

    /// Copying a named pipe would wait forever for something to write to it.
    #[test]
    fn named_pipes_are_never_staged() {
        let home = tempfile::tempdir().unwrap();
        let claude = home.path().join(".claude");
        let pi = home.path().join(".pi/agent");
        std::fs::create_dir_all(&claude).unwrap();
        std::fs::create_dir_all(&pi).unwrap();
        std::fs::write(pi.join("auth.json"), "{}").unwrap();
        for pipe in [claude.join(".credentials.json"), pi.join("models.json")] {
            let made = std::process::Command::new("mkfifo").arg(pipe).status();
            assert!(made.unwrap().success());
        }

        assert!(detect(&CLAUDE_CODE, |_| None, Some(home.path()), true).is_none());
        let detected = detect(&PI, |_| None, Some(home.path()), true).unwrap();
        let staged = build_config(&detected).stage_files;
        assert_eq!(staged.len(), 1, "{staged:?}");
        assert_eq!(staged[0].0, pi.join("auth.json"));
    }

    #[test]
    fn detect_oauth_produces_correct_config() {
        let home = std::env::temp_dir().join("redan-test-oauth-refactor");
        let claude = home.join(".claude");
        let _ = std::fs::create_dir_all(&claude);
        let creds = claude.join(".credentials.json");
        std::fs::write(&creds, "{}").unwrap();

        let detected =
            detect(&CLAUDE_CODE, |_| None, Some(&home), true).expect("should detect via OAuth");
        assert!(matches!(
            detected.auth.method,
            AuthMethod::StagedFiles { .. }
        ));

        let auto = build_config(&detected);
        assert_eq!(auto.config.image.as_deref(), Some("claude-code"));
        assert!(auto.config.secrets.is_empty());

        // CLAUDE_CONFIG_DIR is the guest-only config dir (not the workspace)
        assert_eq!(
            auto.config.env.get("CLAUDE_CONFIG_DIR").map(String::as_str),
            Some("/home/dev/.claude")
        );

        // Credentials staged into rootfs before boot (no mount, no runtime copy)
        assert_eq!(auto.stage_files.len(), 1);
        let (host_path, guest_dir, filename) = &auto.stage_files[0];
        assert_eq!(host_path, &creds);
        assert_eq!(guest_dir, "/home/dev/.claude");
        assert_eq!(filename, ".credentials.json");

        assert!(
            auto.config
                .network
                .allow
                .contains(&"auth.anthropic.com".to_string())
        );
        assert!(auto.messages.iter().any(|m| m.contains("Staging")));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn api_key_takes_precedence_over_staged_files() {
        // Env var is earlier in the auth list than StagedFiles, so it wins
        // even when the credentials file also exists.
        let home = std::env::temp_dir().join("redan-test-precedence-refactor");
        let claude = home.join(".claude");
        let _ = std::fs::create_dir_all(&claude);
        std::fs::write(claude.join(".credentials.json"), "{}").unwrap();

        let detected = detect(
            &CLAUDE_CODE,
            only("ANTHROPIC_API_KEY", "sk"),
            Some(&home),
            true,
        )
        .expect("should detect");
        assert!(matches!(detected.auth.method, AuthMethod::EnvSecret { .. }));

        let auto = build_config(&detected);
        assert!(auto.config.secrets.contains_key("ANTHROPIC_API_KEY"));
        assert!(auto.stage_files.is_empty(), "{:?}", auto.stage_files);

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn no_auth_returns_none() {
        assert!(detect(&CLAUDE_CODE, |_| None, None, true).is_none());
    }

    #[test]
    fn resolve_prefers_api_key_over_oauth_token() {
        // Both env vars set -> API key wins (it's first in the auth list,
        // matching Claude Code's own precedence).
        let r = resolve_auth(&CLAUDE_CODE, |_| Some("value".into()), None).unwrap();
        assert_eq!(resolved_env_var(&r), Some("ANTHROPIC_API_KEY"));
    }

    #[test]
    fn resolve_falls_to_oauth_token_when_only_it_is_set() {
        let r = resolve_auth(&CLAUDE_CODE, only("CLAUDE_CODE_OAUTH_TOKEN", "tok"), None).unwrap();
        assert_eq!(resolved_env_var(&r), Some("CLAUDE_CODE_OAUTH_TOKEN"));
    }

    #[test]
    fn resolve_ignores_empty_env_values() {
        assert!(resolve_auth(&CLAUDE_CODE, only("ANTHROPIC_API_KEY", "  "), None).is_none());
    }

    #[test]
    fn oauth_token_injects_as_secret() {
        let detected = detect(
            &CLAUDE_CODE,
            only("CLAUDE_CODE_OAUTH_TOKEN", "tok"),
            None,
            true,
        )
        .unwrap();
        let auto = build_config(&detected);
        let secret = auto.config.secrets.get("CLAUDE_CODE_OAUTH_TOKEN").unwrap();
        assert_eq!(secret.value, "env://CLAUDE_CODE_OAUTH_TOKEN");
        assert_eq!(secret.hosts, vec!["api.anthropic.com"]);
        // No credentials file staged when an env token is present.
        assert!(auto.stage_files.is_empty(), "{:?}", auto.stage_files);
    }

    #[test]
    fn opencode_reaches_only_the_api_with_its_own_fetches_off() {
        let agent = agent_by_slug("opencode").unwrap();
        let detected = detect(agent, only("ANTHROPIC_API_KEY", "key"), None, true).unwrap();

        let auto = build_config(&detected);

        assert_eq!(auto.config.network.allow, vec!["api.anthropic.com"]);
        assert_eq!(auto.config.command.as_deref(), Some("opencode"));
        for switch in [
            "OPENCODE_DISABLE_AUTOUPDATE",
            "OPENCODE_DISABLE_MODELS_FETCH",
            "OPENCODE_DISABLE_LSP_DOWNLOAD",
        ] {
            assert_eq!(
                auto.config.env.get(switch).map(String::as_str),
                Some("1"),
                "{switch}"
            );
        }
    }

    #[test]
    fn stored_token_injects_as_secret_when_its_env_var_is_unset() {
        let home = tempfile::tempdir().unwrap();
        crate::provider::write_credential(home.path(), "CLAUDE_CODE_OAUTH_TOKEN", "tok").unwrap();

        let detected = detect(&CLAUDE_CODE, |_| None, Some(home.path()), true).unwrap();
        let auto = build_config(&detected);

        let secret = auto.config.secrets.get("CLAUDE_CODE_OAUTH_TOKEN").unwrap();
        assert_eq!(secret.value, "credential://CLAUDE_CODE_OAUTH_TOKEN");
        assert_eq!(secret.hosts, vec!["api.anthropic.com"]);
        let env_wins = detect(
            &CLAUDE_CODE,
            only("CLAUDE_CODE_OAUTH_TOKEN", "tok"),
            Some(home.path()),
            true,
        )
        .unwrap();
        assert_eq!(
            build_config(&env_wins).config.secrets["CLAUDE_CODE_OAUTH_TOKEN"].value,
            "env://CLAUDE_CODE_OAUTH_TOKEN"
        );
    }

    #[test]
    fn exported_token_wins_over_a_stored_key_listed_before_it() {
        let home = tempfile::tempdir().unwrap();
        crate::provider::write_credential(home.path(), "ANTHROPIC_API_KEY", "key").unwrap();

        let r = resolve_auth(
            &CLAUDE_CODE,
            only("CLAUDE_CODE_OAUTH_TOKEN", "tok"),
            Some(home.path()),
        )
        .unwrap();

        assert_eq!(resolved_env_var(&r), Some("CLAUDE_CODE_OAUTH_TOKEN"));
        assert!(!r.stored);
    }

    #[test]
    fn empty_api_key_falls_through_to_staged_files() {
        let home = std::env::temp_dir().join("redan-test-empty-key");
        let claude = home.join(".claude");
        let _ = std::fs::create_dir_all(&claude);
        std::fs::write(claude.join(".credentials.json"), "{}").unwrap();

        // Empty env vars don't match; fall back to staged credentials.
        let detected = detect(&CLAUDE_CODE, |_| Some(String::new()), Some(&home), true)
            .expect("should fall through to staged files");
        assert!(matches!(
            detected.auth.method,
            AuthMethod::StagedFiles { .. }
        ));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn empty_api_key_no_files_returns_none() {
        assert!(detect(&CLAUDE_CODE, |_| Some("  ".into()), None, true).is_none());
    }

    #[test]
    fn needs_image_build_when_image_missing() {
        let detected =
            detect(&CLAUDE_CODE, only("ANTHROPIC_API_KEY", "sk"), None, false).expect("detect");
        let auto = build_config(&detected);
        assert!(auto.needs_image_build);
        assert!(auto.messages.iter().any(|m| m.contains("will build")));
    }

    #[test]
    fn pi_api_key_produces_correct_config() {
        let detected = detect(&PI, only("ANTHROPIC_API_KEY", "sk-ant-test123"), None, true)
            .expect("should detect Pi via API key");
        assert!(matches!(detected.auth.method, AuthMethod::EnvSecret { .. }));

        let auto = build_config(&detected);
        assert_eq!(auto.config.image.as_deref(), Some("pi"));
        assert_eq!(auto.config.command.as_deref(), Some("pi"));
        assert_eq!(auto.run_as, Some("dev"));
        assert_eq!(
            auto.config.env.get("HOME").map(String::as_str),
            Some("/home/dev")
        );

        let secret = auto.config.secrets.get("ANTHROPIC_API_KEY").unwrap();
        assert_eq!(secret.value, "env://ANTHROPIC_API_KEY");
        assert_eq!(secret.hosts, vec!["api.anthropic.com"]);
    }

    #[test]
    fn pi_staged_files_stages_only_present_files() {
        let home = std::env::temp_dir().join("redan-test-pi-creds");
        let agent_dir = home.join(".pi/agent");
        let _ = std::fs::create_dir_all(&agent_dir);
        std::fs::write(agent_dir.join("auth.json"), "{}").unwrap();
        std::fs::write(agent_dir.join("settings.json"), "{}").unwrap();
        // models.json intentionally absent: only existing files get staged

        let detected = detect(&PI, |_| None, Some(&home), true)
            .expect("should detect Pi via staged credentials");
        let auto = build_config(&detected);

        assert_eq!(auto.stage_files.len(), 2);
        let filenames: Vec<&str> = auto
            .stage_files
            .iter()
            .map(|(_, _, f)| f.as_str())
            .collect();
        assert!(filenames.contains(&"auth.json"));
        assert!(filenames.contains(&"settings.json"));
        assert!(!filenames.contains(&"models.json"));

        for (_, dir, _) in &auto.stage_files {
            assert_eq!(dir, "/home/dev/.pi/agent");
        }

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn agent_by_slug_resolves_known() {
        assert_eq!(agent_by_slug("claude").map(|a| a.name), Some("Claude Code"));
        assert_eq!(agent_by_slug("pi").map(|a| a.name), Some("Pi"));
    }

    #[test]
    fn agent_by_slug_unknown_is_none() {
        assert!(agent_by_slug("nope").is_none());
    }

    #[test]
    fn agent_slugs_lists_registry() {
        let slugs = agent_slugs();
        assert!(slugs.contains(&"claude"));
        assert!(slugs.contains(&"pi"));
    }

    #[test]
    fn resolve_unknown_slug_errors() {
        let dirs = Dirs::from_env(|var| {
            if var == "HOME" {
                Some("/home/you".into())
            } else {
                None
            }
        })
        .unwrap();
        assert!(matches!(
            resolve_by_slug("nope", &dirs),
            Err(ResolveError::Unknown)
        ));
    }

    fn empty_flags() -> ExecFlags<'static> {
        ExecFlags {
            image: &None,
            rootfs: &None,
            command: &None,
            secrets: &[],
            secret_file: &None,
            mounts: &[],
            discover: false,
        }
    }

    #[test]
    fn explicit_flags_none_when_empty() {
        assert!(!has_explicit_flags(&empty_flags()));
    }

    #[test]
    fn explicit_flags_detects_image() {
        let img = Some("myimage".into());
        assert!(has_explicit_flags(&ExecFlags {
            image: &img,
            ..empty_flags()
        }));
    }

    #[test]
    fn explicit_flags_detects_command() {
        let cmd = Some("echo hello".into());
        assert!(has_explicit_flags(&ExecFlags {
            command: &cmd,
            ..empty_flags()
        }));
    }

    #[test]
    fn explicit_flags_detects_discover() {
        assert!(has_explicit_flags(&ExecFlags {
            discover: true,
            ..empty_flags()
        }));
    }

    #[test]
    fn host_from_https_url() {
        assert_eq!(
            host_from_remote_url("https://github.com/user/repo.git"),
            Some("github.com".into())
        );
    }

    #[test]
    fn host_from_ssh_url() {
        assert_eq!(
            host_from_remote_url("git@github.com:user/repo.git"),
            Some("github.com".into())
        );
    }

    #[test]
    fn host_from_https_with_port() {
        assert_eq!(
            host_from_remote_url("https://gitlab.example.com:8443/group/repo.git"),
            Some("gitlab.example.com".into())
        );
    }

    #[test]
    fn host_from_ssh_custom_host() {
        assert_eq!(
            host_from_remote_url("git@gitlab.internal.corp:team/project.git"),
            Some("gitlab.internal.corp".into())
        );
    }

    /// The SSH relay reaches it, so it's allowed like any other host.
    #[test]
    fn host_from_ssh_host_with_an_underscore() {
        assert_eq!(
            host_from_remote_url("git@git_box.lan:team/repo.git"),
            Some("git_box.lan".into())
        );
    }

    #[test]
    fn host_from_ssh_scheme() {
        assert_eq!(
            host_from_remote_url("ssh://git@github.com/org/repo.git"),
            Some("github.com".into())
        );
    }

    #[test]
    fn host_from_ssh_scheme_with_port() {
        assert_eq!(
            host_from_remote_url("ssh://git@gitlab.example.com:2222/group/repo.git"),
            Some("gitlab.example.com".into())
        );
    }

    /// A token in a remote URL is neither a host to allow nor something to
    /// print, and an `@` in the path isn't the end of the user part.
    #[test]
    fn host_from_remote_url_skips_credentials_and_paths() {
        for (url, host) in [
            (
                "https://x-access-token:ghs_secret@github.com/o/r.git",
                "github.com",
            ),
            (
                "https://oauth2:glpat-secret@gitlab.com/g/r.git",
                "gitlab.com",
            ),
            ("https://ghp_secret@github.com/o/r.git", "github.com"),
            ("https://chris@bitbucket.org/ws/r.git", "bitbucket.org"),
            ("ssh://git@github.com/org/repo@v2.git", "github.com"),
        ] {
            assert_eq!(host_from_remote_url(url).as_deref(), Some(host), "{url}");
        }
    }

    /// An SCP-style remote is `[user@]host:path`, so only an `@` before the
    /// first `:` ends a user part, and other URL schemes or local paths name
    /// no host.
    #[test]
    fn host_from_scp_style_remote_ends_at_the_first_colon() {
        for (url, host) in [
            ("github.com:org/repo@evil.example", Some("github.com")),
            ("github.com:org/repo.git", Some("github.com")),
            ("git@github.com:org/repo@v2.git", Some("github.com")),
            ("file:///srv/git/repo.git", None),
            ("/srv/git/repo.git", None),
        ] {
            assert_eq!(host_from_remote_url(url).as_deref(), host, "{url}");
        }
    }

    #[test]
    fn host_from_nonsense_returns_none() {
        assert_eq!(host_from_remote_url("not-a-url"), None);
    }

    #[test]
    fn host_from_remote_url_skips_hosts_that_would_widen_the_allowlist() {
        for url in [
            "https://*/repo.git",
            "https://*.com/repo.git",
            "git@*:org/repo.git",
            "ssh://git@*/org/repo.git",
        ] {
            assert_eq!(host_from_remote_url(url), None, "{url}");
        }
    }
}
