//! `redan exec` and `redan run`: combine the agent profile, `redan.toml` and
//! your flags into one launch request, then start the session.

use redan::config;
use redan::dirs::Dirs;
use redan::image;

use crate::cmd::{self, Failure};

/// Whether a session runs attached to this process or in a background daemon.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaunchMode {
    Foreground,
    Detached,
}

impl LaunchMode {
    pub(crate) const fn from_detach_flag(detach: bool) -> Self {
        if detach {
            Self::Detached
        } else {
            Self::Foreground
        }
    }
}

pub(crate) struct ExecArgs {
    pub(crate) image_name: Option<String>,
    pub(crate) rootfs: Option<String>,
    pub(crate) command: Option<String>,
    pub(crate) interactive: bool,
    pub(crate) timeout: Option<u64>,
    pub(crate) secrets: Vec<String>,
    pub(crate) secret_file: Option<String>,
    pub(crate) allow_hosts: Vec<String>,
    pub(crate) mounts: Vec<String>,
    pub(crate) audit_log: Option<String>,
    pub(crate) forwards: Vec<String>,
    pub(crate) discover: bool,
    pub(crate) mode: LaunchMode,
    pub(crate) name: Option<String>,
    pub(crate) run_as: Option<String>,
    pub(crate) browser: bool,
}

pub(crate) fn exec(
    args: ExecArgs,
    policy: Option<&redan::policy::Loaded>,
    dirs: &Dirs,
) -> Result<i32, Failure> {
    let config_file = cmd::trust::load_config(dirs)?;
    if let Some((ref path, _, _)) = config_file {
        eprintln!("config: {}", path.display());
    }

    let explicit = redan::auto_detect::has_explicit_flags(&redan::auto_detect::ExecFlags {
        image: &args.image_name,
        rootfs: &args.rootfs,
        command: &args.command,
        secrets: &args.secrets,
        secret_file: &args.secret_file,
        mounts: &args.mounts,
        discover: args.discover,
    });

    // Three paths:
    // 1. Config file exists → use it (existing behavior)
    // 2. Explicit CLI flags → use them (existing behavior)
    // 3. Neither → try auto-detect
    let (cfg, agent, run_as, stage_files, named_hosts) = if let Some((_, cfg, source)) = config_file
    {
        let named = if source == config::ConfigSource::User {
            hosts_named_in(&cfg)
        } else {
            Vec::new()
        };
        (cfg, None, None, Vec::new(), named)
    } else if !explicit {
        // No config, no explicit flags: try auto-detect
        if let Some(auto) = redan::auto_detect::detect(dirs) {
            build_image_if_needed(&auto, dirs)?;
            for msg in &auto.messages {
                eprintln!("  {msg}");
            }
            let mut auto = auto;
            let named = hosts_named_in(&auto.config);
            allow_git_remote_hosts(&mut auto, policy);
            let run_as = auto.run_as.map(Into::into);
            (
                auto.config,
                Some(auto.agent.to_string()),
                run_as,
                auto.stage_files,
                named,
            )
        } else {
            eprintln!("no redan.toml found and auto-detect failed.");
            eprintln!();
            eprintln!("  Auto-detect needs one of:");
            eprintln!("    export ANTHROPIC_API_KEY=sk-ant-...    (API key)");
            eprintln!("    claude login                           (OAuth/Pro/Max/Team)");
            eprintln!();
            eprintln!("  Or create a config:");
            eprintln!("    redan init          generate a redan.toml");
            eprintln!("    redan init --claude  generate config + devcontainer for Claude Code");
            eprintln!();
            eprintln!("  Or specify an image directly:");
            eprintln!("    redan exec --image <name> -- <command>");
            return Err(Failure::from(
                "    redan image list    show available images",
            ));
        }
    } else {
        (
            config::Config::default(),
            None,
            None,
            Vec::new(),
            Vec::new(),
        )
    };

    launch(
        &cfg,
        policy,
        agent,
        run_as,
        &stage_files,
        named_hosts,
        args,
        dirs,
    )
}

/// The hosts `cfg` names itself: its allowlist and the hosts its secrets are
/// bound to.
fn hosts_named_in(cfg: &config::Config) -> Vec<String> {
    let mut hosts = cfg.network.allow.clone();
    hosts.extend(
        cfg.secret_specs()
            .iter()
            .flat_map(|spec| cmd::exec::secret_spec_hosts(spec)),
    );
    hosts
}

/// Allow the hosts of the project's git remotes, so git push and pull work
/// out of the box. An admin policy's ceiling is the only source of hosts, so
/// under one they aren't added.
fn allow_git_remote_hosts(
    auto: &mut redan::auto_detect::AutoDetected,
    policy: Option<&redan::policy::Loaded>,
) {
    if policy.is_some() || auto.git_hosts.is_empty() {
        return;
    }
    eprintln!("  Allowing git remote hosts: {}", auto.git_hosts.join(", "));
    auto.config.network.allow.append(&mut auto.git_hosts);
}

/// Build an agent's image if auto-detect flagged it missing.
fn build_image_if_needed(
    auto: &redan::auto_detect::AutoDetected,
    dirs: &Dirs,
) -> Result<(), Failure> {
    if !auto.needs_image_build {
        return Ok(());
    }
    let image_name = auto.config.image.as_deref().unwrap_or("unknown");
    eprintln!("Building {image_name} image (this may take a minute)...");
    cmd::image::build_bundled_image(image_name, dirs)
        .map_err(|e| Failure::from(format!("error: failed to build {image_name} image: {e}")))?;
    eprintln!("Image {image_name} built successfully.");
    Ok(())
}

/// Resolve final config from a base Config plus CLI overrides, then boot.
/// Shared by `redan exec` (base from config/flags/auto-detect) and
/// `redan run` (base from a named agent profile).
#[expect(
    clippy::too_many_lines,
    reason = "sequential config merge then boot, the steps share many locals"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "the inputs a launch combines, until launch planning gets its own type (#142)"
)]
fn launch(
    cfg: &config::Config,
    policy: Option<&redan::policy::Loaded>,
    agent: Option<String>,
    detected_run_as: Option<String>,
    stage_files: &[(std::path::PathBuf, String, String)],
    mut named_hosts: Vec<String>,
    args: ExecArgs,
    dirs: &Dirs,
) -> Result<i32, Failure> {
    let run_as = args.run_as.or(detected_run_as);
    if let Some(loaded) = policy
        && let Err(e) = cmd::policy::check_typed(loaded, &args.allow_hosts, &args.forwards)
    {
        return Err(Failure::from(format!("error: {e}")));
    }

    let mut all_secrets =
        cmd::exec::collect_secret_specs(&args.secrets, args.secret_file.as_deref())?;
    named_hosts.extend(args.allow_hosts.iter().cloned());
    named_hosts.extend(
        all_secrets
            .iter()
            .flat_map(|spec| cmd::exec::secret_spec_hosts(spec)),
    );
    all_secrets.extend(cfg.secret_specs());
    let secrets = all_secrets;

    let image_name = args.image_name.or_else(|| cfg.image.clone());
    let rootfs = args.rootfs.or_else(|| cfg.rootfs.clone());
    let command = args.command.or_else(|| cfg.command.clone());
    let timeout = args.timeout.or(cfg.timeout).unwrap_or(3600);
    let interactive = args.interactive || cfg.interactive.unwrap_or(false);
    let log_destination = if interactive || redan::terminal::stdin_is_tty() {
        cmd::exec::LogDestination::SessionFile
    } else {
        cmd::exec::LogDestination::Stderr
    };
    let audit_log = args.audit_log.or_else(|| cfg.audit_log.clone());

    let mut allow_hosts = args.allow_hosts;
    allow_hosts.extend(cfg.network.allow.clone());

    // Import allowedDomains from Claude Code settings if present. With
    // allow-all on there's nothing for them to add.
    if !allow_hosts.iter().any(|h| h == redan::host::ALL) {
        let claude = config::claude_allowed_domains(std::path::Path::new("."), Some(dirs.home()));
        for warning in &claude.warnings {
            eprintln!("warning: {warning}");
        }
        if !claude.hosts.is_empty() {
            log::info!(
                "allowing hosts from Claude Code settings: {}",
                claude.hosts.join(", ")
            );
            allow_hosts.extend(claude.hosts);
        }
    }

    // Validate the allowlist before anything touches the image or a detached
    // session starts.
    for host in &allow_hosts {
        if let Some(e) = redan::host::entry_error(host) {
            return Err(Failure::from(format!("error: {e}")));
        }
    }
    if let Some(pattern) = cfg
        .files
        .hide
        .iter()
        .chain(&cfg.files.read_only)
        .find(|pattern| pattern.starts_with('!'))
    {
        return Err(Failure::from(format!(
            "error: [files] patterns can't start with `!`, since that would make a path redan \
             keeps read-only writable: {pattern:?}"
        )));
    }
    if let Err(e) = redan::filter::Rules::new(&cfg.files.hide, &cfg.files.read_only) {
        return Err(Failure::from(format!("error: [files] has an {e}")));
    }

    let mut forwards = args.forwards;
    forwards.extend(cfg.network.forward.clone());

    let mut mounts = args.mounts;
    mounts.extend(cfg.mount_specs());

    let rootfs_path = match (&image_name, &rootfs) {
        (Some(name), _) => {
            let p = match image::image_path(name, dirs) {
                Ok(p) => p,
                Err(e) => {
                    return Err(Failure::from(format!("error: {e}")));
                }
            };
            if !p.exists() {
                return Err(Failure::from(format!(
                    "image '{name}' not found. Run: redan image create {name} ..."
                )));
            }
            // Warn about stale images (don't block execution)
            if let Some(meta) = redan::image_meta::ImageMeta::load(&p)
                && let Some(days) = meta.age_days()
                && days > 30
            {
                eprintln!(
                    "warning: image '{name}' is {days} days old. Run: redan image update {name}"
                );
            }
            p.to_string_lossy().into_owned()
        }
        (_, Some(path)) => path.clone(),
        (None, None) => {
            eprintln!("no image specified. Set image in redan.toml or pass --image <name>");
            eprintln!("  redan init          generate a redan.toml");
            return Err(Failure::from("  redan image list    show available images"));
        }
    };
    let command = command.unwrap_or_else(|| {
        if interactive {
            "/bin/sh".to_string()
        } else {
            "echo 'no command specified; use: redan exec --image <name> -- <command>'".to_string()
        }
    });
    let mut request = cmd::exec::LaunchRequest {
        agent,
        rootfs: rootfs_path,
        command,
        interactive,
        timeout_secs: timeout,
        secret_specs: secrets,
        allow_host_specs: allow_hosts,
        named_hosts,
        forward_specs: forwards,
        mount_specs: mounts,
        audit_log_path: audit_log,
        image_name,
        guest_env: cfg.env.clone(),
        discover: args.discover,
        session_name: args.name,
        run_as,
        stage_files: stage_files.to_vec(),
        hide: cfg.files.hide.clone(),
        read_only: cfg.files.read_only.clone(),
        browser: args.browser,
        ssh: true,
        deny_git_push: false,
        host_ceiling: None,
    };
    cmd::policy::enforce(policy, &mut request, dirs)?;
    if let Some(loaded) = policy {
        eprintln!("policy: {}", cmd::policy::describe(loaded));
    }
    if args.mode == LaunchMode::Detached {
        cmd::daemon::spawn(&request, dirs)?;
        Ok(0)
    } else {
        cmd::exec::run(&request, None, log_destination, dirs)
    }
}

pub(crate) struct RunArgs {
    pub(crate) agent: Option<String>,
    pub(crate) allow_hosts: Vec<String>,
    pub(crate) browser: bool,
    pub(crate) mounts: Vec<String>,
    pub(crate) forwards: Vec<String>,
    pub(crate) secrets: Vec<String>,
    pub(crate) secret_file: Option<String>,
    pub(crate) audit_log: Option<String>,
    pub(crate) timeout: Option<u64>,
    pub(crate) discover: bool,
    pub(crate) detach: bool,
    pub(crate) name: Option<String>,
    pub(crate) extra: Vec<String>,
}

/// Resolve which agent `redan run` should launch. Exits with a helpful
/// message if the slug is unknown, the agent lacks credentials, or no
/// agent could be auto-detected.
fn resolve_run_target(
    agent: Option<&str>,
    dirs: &Dirs,
) -> Result<redan::auto_detect::AutoDetected, Failure> {
    use redan::auto_detect::{self, ResolveError};

    let Some(slug) = agent else {
        let Some(auto) = auto_detect::detect(dirs) else {
            eprintln!(
                "no agent detected. Known agents: {}",
                auto_detect::agent_slugs().join(", ")
            );
            eprintln!();
            eprintln!("  Authenticate one, then `redan run <agent>`:");
            eprintln!("    export ANTHROPIC_API_KEY=sk-ant-...   (API key)");
            return Err(Failure::from(
                "    claude login                          (Claude Pro/Max/Team)",
            ));
        };
        return Ok(auto);
    };

    match auto_detect::resolve_by_slug(slug, dirs) {
        Ok(auto) => Ok(auto),
        Err(ResolveError::Unknown) => {
            eprintln!(
                "unknown agent '{slug}'. Available: {}",
                auto_detect::agent_slugs().join(", ")
            );
            Err(Failure::from(
                "  Or run `redan run` with no agent to auto-detect.",
            ))
        }
        Err(ResolveError::NoAuth(found)) => {
            eprintln!(
                "{} found, but no credentials in this environment.",
                found.name
            );
            print_agent_auth_hint(found);
            Err(Failure::reported())
        }
    }
}

/// `redan run <agent>`: launch a named agent profile (or auto-detect when
/// no agent is given), then funnel into the shared `launch` path.
pub(crate) fn run(
    args: RunArgs,
    policy: Option<&redan::policy::Loaded>,
    dirs: &Dirs,
) -> Result<i32, Failure> {
    // Trust-gate the project redan.toml up front, before any agent setup,
    // messages, or image build, so an untrusted config stops here cleanly
    // instead of after a wall of setup output. load_config refuses
    // if the config needs trust it doesn't have.
    let project_config = cmd::trust::load_config(dirs)?;

    let auto = resolve_run_target(args.agent.as_deref(), dirs)?;

    build_image_if_needed(&auto, dirs)?;
    for msg in &auto.messages {
        eprintln!("  {msg}");
    }
    let mut auto = auto;
    let mut named_hosts = hosts_named_in(&auto.config);
    allow_git_remote_hosts(&mut auto, policy);

    let run_as = auto.run_as.map(Into::into);
    let stage_files = auto.stage_files;

    // The agent profile is a set of defaults; a project redan.toml layers on
    // top (overriding on conflict), then CLI flags override both in `launch`.
    // Precedence: agent defaults < redan.toml < CLI. With no redan.toml the
    // merge is a no-op.
    let config = match project_config {
        Some((path, project, source)) => {
            eprintln!("config: {}", path.display());
            if source == config::ConfigSource::User {
                named_hosts.extend(hosts_named_in(&project));
            }
            config::overlay(auto.config, project)
        }
        None => auto.config,
    };

    // Append any post-`--` args to the agent command (e.g. an initial prompt).
    let command = if args.extra.is_empty() {
        None
    } else {
        let base = config.command.clone().unwrap_or_default();
        let extra = args
            .extra
            .iter()
            .map(|a| shell_quote(a))
            .collect::<Vec<_>>()
            .join(" ");
        Some(format!("{base} {extra}").trim().to_string())
    };

    launch(
        &config,
        policy,
        Some(auto.agent.to_string()),
        run_as,
        &stage_files,
        named_hosts,
        ExecArgs {
            image_name: None, // the agent's Config carries the image
            rootfs: None,
            command,
            interactive: false, // the agent's Config carries interactive
            timeout: args.timeout,
            secrets: args.secrets,
            secret_file: args.secret_file,
            allow_hosts: args.allow_hosts,
            mounts: args.mounts,
            audit_log: args.audit_log,
            forwards: args.forwards,
            discover: args.discover,
            mode: LaunchMode::from_detach_flag(args.detach),
            name: args.name,
            run_as: None, // the agent's run_as flows via detected_run_as
            browser: args.browser,
        },
        dirs,
    )
}

/// Print how to authenticate an agent whose creds weren't found.
fn print_agent_auth_hint(agent: &redan::auto_detect::AgentDef) {
    use redan::auto_detect::AuthMethod;
    for method in agent.auth {
        match method {
            AuthMethod::EnvSecret {
                env_var: "CLAUDE_CODE_OAUTH_TOKEN",
                ..
            } => {
                eprintln!(
                    "  run `claude setup-token`, then `redan login claude` and paste the token"
                );
            }
            AuthMethod::EnvSecret { env_var, .. } if *env_var == agent.primary_env => {
                eprintln!(
                    "  run `redan login {}`, or export {env_var}=...",
                    agent.slug
                );
            }
            AuthMethod::EnvSecret { env_var, .. } => eprintln!("  or export {env_var}=..."),
            AuthMethod::StagedFiles { dir, probe, .. } => {
                eprintln!(
                    "  or sign in so ~/{dir}/{probe} exists (less reliable; it can go stale)"
                );
            }
        }
    }
}

/// Single-quote a shell argument so it survives `/bin/sh -c`.
fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::shell_quote;
    #[test]
    fn shell_quote_wraps_plain_arg() {
        assert_eq!(shell_quote("fix the bug"), "'fix the bug'");
    }

    #[test]
    fn shell_quote_escapes_embedded_single_quote() {
        // don't -> 'don'\''t' (close, escaped quote, reopen)
        assert_eq!(shell_quote("don't"), "'don'\\''t'");
    }

    #[test]
    fn shell_quote_neutralizes_shell_metacharacters() {
        // Passthrough args must not break out of the agent command.
        assert_eq!(shell_quote("; rm -rf /"), "'; rm -rf /'");
        assert_eq!(shell_quote("$(whoami)"), "'$(whoami)'");
        assert_eq!(shell_quote("a && b"), "'a && b'");
    }
}
