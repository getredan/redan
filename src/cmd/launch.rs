//! `redan exec` and `redan run`: combine the agent profile, `redan.toml` and
//! your flags into one launch request, then start the session.

use redan::config;
use redan::dirs::Dirs;
use redan::image;

use crate::cmd::{self, Failure};

/// Whether a session runs attached to this process or in a background daemon.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum LaunchMode {
    #[default]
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

#[derive(Default)]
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
    pub(crate) log_file: Option<std::path::PathBuf>,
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
    // An agent's login file only goes into the guest when there's no config.
    let config_file = cmd::trust::load_config(None, dirs)?;
    if let Some((path, _, _)) = &config_file {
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
    let base = if let Some((_, cfg, source)) = config_file {
        let named_hosts = if source == config::ConfigSource::User {
            cfg.hosts()
        } else {
            Vec::new()
        };
        Base {
            named_hosts,
            ..Base::plain(cfg)
        }
    } else if !explicit {
        // No config, no explicit flags: try auto-detect
        if let Some(mut auto) = redan::auto_detect::detect(dirs) {
            build_image_if_needed(&auto, dirs)?;
            for msg in &auto.messages {
                eprintln!("  {msg}");
            }
            let named_hosts = auto.config.hosts();
            allow_git_remote_hosts(&mut auto, policy);
            Base {
                agent: Some(auto.agent.to_string()),
                run_as: auto.run_as.map(Into::into),
                stage_files: auto.stage_files,
                named_hosts,
                config: auto.config,
            }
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
        Base::plain(config::Config::default())
    };

    launch(base, args, policy, dirs)
}

/// What a launch starts from before your flags: the config, and for an
/// agent profile its name, its user, the files it stages and the hosts it
/// names.
pub(crate) struct Base {
    pub(crate) config: config::Config,
    pub(crate) agent: Option<String>,
    pub(crate) run_as: Option<String>,
    pub(crate) stage_files: Vec<(std::path::PathBuf, String, String)>,
    /// Hosts you or the agent profile named, see
    /// [`cmd::exec::LaunchRequest::named_hosts`].
    pub(crate) named_hosts: Vec<String>,
}

impl Base {
    /// `config` with nothing else, for a `redan.toml` or your flags alone.
    pub(crate) const fn plain(config: config::Config) -> Self {
        Self {
            config,
            agent: None,
            run_as: None,
            stage_files: Vec::new(),
            named_hosts: Vec::new(),
        }
    }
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

/// Read what the launch needs from this machine, plan it, apply the
/// policy, and start the session in the foreground or in a daemon.
fn launch(
    base: Base,
    args: ExecArgs,
    policy: Option<&redan::policy::Loaded>,
    dirs: &Dirs,
) -> Result<i32, Failure> {
    if let Some(loaded) = policy
        && let Err(e) = cmd::policy::check_typed(loaded, &args.allow_hosts, &args.forwards)
    {
        return Err(Failure::from(format!("error: {e}")));
    }
    let cli_secrets = cmd::exec::collect_secret_specs(&args.secrets, args.secret_file.as_deref())?;
    let mut allowed = args.allow_hosts.clone();
    allowed.extend(base.config.network.allow.clone());
    // With allow-all on there's nothing for Claude Code's domains to add.
    let allows_all = allowed.iter().any(|h| h == redan::host::ALL);
    let cwd = std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .map_err(|e| Failure::from(format!("cannot resolve the current directory: {e}")))?;
    if cwd.to_str().is_none() {
        return Err(Failure::from(format!(
            "cannot start in {}: its path isn't valid UTF-8",
            cwd.display()
        )));
    }
    let facts = Facts {
        cwd,
        cli_secrets,
        claude_hosts: if allows_all {
            Vec::new()
        } else {
            claude_hosts(&allowed, !base.stage_files.is_empty(), dirs)
        },
        terminal: redan::terminal::stdin_is_tty(),
    };
    let mode = args.mode;

    let Plan {
        mut request,
        log_destination,
        mut warnings,
    } = plan(base, args, facts, |name| find_image(name, dirs))?;
    cmd::policy::enforce(policy, &mut request, dirs)?;
    refuse_links_out(&request)?;
    refuse_hidden_mounts(&request)?;
    // The policy may have dropped some forwards, so look at them after it.
    warnings.extend(forward_warnings(&request.forward_specs)?);
    for warning in &warnings {
        eprintln!("warning: {warning}");
    }
    if let Some(loaded) = policy {
        eprintln!("policy: {}", cmd::policy::describe(loaded));
    }
    if !request.mount_specs.is_empty() && !request.hide.is_empty() {
        // A test that imports a hidden module fails in the guest with an
        // error that doesn't mention redan, so say what's hidden up front.
        // The patterns can come from a cloned project's config.
        let hidden = cmd::trust::escape_controls(&request.hide.join(", "));
        eprintln!("hiding from the guest: {hidden}");
    }
    cmd::session::remove_leftover_guest_shares(dirs);
    if mode == LaunchMode::Detached {
        // The session reads git's config itself. If that doesn't work, it should
        // fail in your terminal and not in its log.
        cmd::exec::git_paths(&request)?;
        cmd::daemon::spawn(&request, dirs)?;
        Ok(0)
    } else {
        let session_id = redan::session::new_id();
        cmd::exec::run(&request, &session_id, log_destination, dirs)
    }
}

/// Refuse a mount of a folder that `[files]` hides. The guest would only see an
/// empty folder there.
fn refuse_hidden_mounts(request: &cmd::exec::LaunchRequest) -> Result<(), Failure> {
    for spec in &request.mount_specs {
        let mount = redan::spec::MountSpec::parse(spec);
        let source = std::fs::canonicalize(&mount.host)
            .map_err(|e| Failure::from(format!("cannot resolve {}: {e}", mount.host)))?;
        let hide = redan::filter::patterns_for_mount(&request.hide, &source, &request.project);
        let rules = redan::filter::Rules::new(&hide, &[], &[])
            .map_err(|e| Failure::from(format!("error: [files] has an {e}")))?;
        let (_, root) = redan::filter::base_and_root(&source, &request.project);
        if rules.hidden(&root.to_string_lossy()) {
            return Err(Failure::from(format!(
                "mount source is hidden by a [files] rule: {}",
                mount.host
            )));
        }
    }
    Ok(())
}

/// Refuse a mount or an audit log that a link in your project leads out of it. The
/// guest can make such a link, and the next session would follow it. `--log-file`
/// is open already at this point, and it never comes from a config.
fn refuse_links_out(request: &cmd::exec::LaunchRequest) -> Result<(), Failure> {
    let mut paths = Vec::new();
    for spec in &request.mount_specs {
        paths.push(redan::spec::MountSpec::parse(spec).host);
    }
    paths.extend(request.audit_log_path.clone());
    for path in paths {
        let absolute = std::path::absolute(&path)
            .map_err(|e| Failure::from(format!("cannot resolve {path}: {e}")))?;
        if let Some(target) = redan::links::led_out_of(&request.project, &absolute) {
            return Err(Failure::from(format!(
                "{path} leads out of your project, to {target}. If that's what you want, use \
                 {target} instead.",
                target = target.display()
            )));
        }
    }
    Ok(())
}

/// Warnings about the forwards `specs` that reach a port below 1024, which
/// usually belongs to a system service.
fn forward_warnings(specs: &[String]) -> Result<Vec<String>, Failure> {
    let mut warnings = Vec::new();
    for forward in cmd::exec::parse_forwards(specs)? {
        if forward.host_port < 1024 {
            warnings.push(format!(
                "forwarding to privileged host port {}, make sure this is intentional",
                forward.host_port
            ));
        }
    }
    Ok(warnings)
}

/// The `allowedDomains` in Claude Code's settings, printing what's wrong with
/// any it skipped.
///
/// With a login file in the guest, only your own settings count. The
/// project's come with the repo, and its hosts could receive that file. The
/// ones not in `allowed` anyway are named in a warning.
fn claude_hosts(allowed: &[String], has_login_file: bool, dirs: &Dirs) -> Vec<String> {
    let mut claude = config::claude_allowed_domains(std::path::Path::new("."), Some(dirs.home()));
    if has_login_file {
        let yours = config::claude_allowed_domains(dirs.home(), None).hosts;
        claude
            .warnings
            .extend(left_out_warning(&claude.hosts, &yours, allowed));
        claude.hosts = yours;
    }
    for warning in &claude.warnings {
        eprintln!("warning: {warning}");
    }
    if !claude.hosts.is_empty() {
        log::info!(
            "allowing hosts from Claude Code settings: {}",
            claude.hosts.join(", ")
        );
    }
    claude.hosts
}

/// A warning that names the hosts in `found` that neither `yours` nor
/// `allowed` covers, or `None` if there are none.
fn left_out_warning(found: &[String], yours: &[String], allowed: &[String]) -> Option<String> {
    let mut left_out = found.to_vec();
    left_out.retain(|host| {
        !redan::host::any_covers(yours, host) && !redan::host::any_covers(allowed, host)
    });
    if left_out.is_empty() {
        return None;
    }
    // The guest can fill the project's settings.
    let more = left_out.len().saturating_sub(config::MAX_SKIP_WARNINGS);
    left_out.truncate(config::MAX_SKIP_WARNINGS);
    let mut hosts = left_out.join(", ");
    if more > 0 {
        hosts = format!("{hosts} and {more} more");
    }
    Some(format!(
        "not allowing {hosts} from this project's Claude Code settings, since your login file \
         goes into the guest. Pass --allow-host for the ones you need"
    ))
}

/// An image as a launch finds it.
struct ImageLookup {
    path: std::path::PathBuf,
    exists: bool,
    age_days: Option<u64>,
}

fn find_image(name: &str, dirs: &Dirs) -> Result<ImageLookup, String> {
    let path = image::image_path(name, dirs).map_err(|e| e.to_string())?;
    Ok(ImageLookup {
        exists: path.exists(),
        age_days: redan::image_meta::ImageMeta::load(&path).and_then(|meta| meta.age_days()),
        path,
    })
}

/// What a launch reads from this machine, gathered first so [`plan`] can
/// be a pure function.
struct Facts {
    /// The directory you started redan in, without links.
    cwd: std::path::PathBuf,
    /// Your `--secret` and `--secret-file` specs.
    cli_secrets: Vec<String>,
    /// `allowedDomains` from Claude Code's settings, empty under allow-all.
    claude_hosts: Vec<String>,
    /// Whether stdin is a terminal.
    terminal: bool,
}

/// A planned launch: the request a session runs, where its logs go, and
/// what to tell you before it starts.
struct Plan {
    request: cmd::exec::LaunchRequest,
    log_destination: cmd::exec::LogDestination,
    warnings: Vec<String>,
}

/// How old an image gets before a launch suggests `redan image update`.
const STALE_IMAGE_DAYS: u64 = 30;

/// The rootfs a session boots: the image `image_name` names, looked up with
/// `image`, or the `rootfs` path. A stale image adds to `warnings`.
fn rootfs_for(
    image_name: Option<&str>,
    rootfs: Option<String>,
    image: impl Fn(&str) -> Result<ImageLookup, String>,
    warnings: &mut Vec<String>,
) -> Result<String, Failure> {
    match (image_name, rootfs) {
        (Some(name), _) => {
            let found = image(name).map_err(|e| Failure::from(format!("error: {e}")))?;
            if !found.exists {
                return Err(Failure::from(format!(
                    "image '{name}' not found. Run: redan image create {name} ..."
                )));
            }
            if let Some(days) = found.age_days
                && days > STALE_IMAGE_DAYS
            {
                warnings.push(format!(
                    "image '{name}' is {days} days old. Run: redan image update {name}"
                ));
            }
            Ok(found.path.to_string_lossy().into_owned())
        }
        (None, Some(path)) => Ok(path),
        (None, None) => Err(Failure::from(
            "no image specified. Set image in redan.toml or pass --image <name>\n  \
             redan init          generate a redan.toml\n  \
             redan image list    show available images",
        )),
    }
}

/// Combine `base` and your flags `args` into the request a session runs.
/// Your flags win over the config, which wins over an agent profile's
/// defaults, and lists add up. Everything that can be refused without
/// touching the machine is refused here.
fn plan(
    base: Base,
    args: ExecArgs,
    facts: Facts,
    image: impl Fn(&str) -> Result<ImageLookup, String>,
) -> Result<Plan, Failure> {
    let Base {
        config: cfg,
        agent,
        run_as: base_run_as,
        stage_files,
        mut named_hosts,
    } = base;
    named_hosts.extend(args.allow_hosts.iter().cloned());
    for spec in &facts.cli_secrets {
        named_hosts.extend(cmd::exec::secret_spec_hosts(spec));
    }
    let mut secrets = facts.cli_secrets;
    secrets.extend(cfg.secret_specs());

    let image_name = args.image_name.or_else(|| cfg.image.clone());
    let rootfs = args.rootfs.or_else(|| cfg.rootfs.clone());
    let command = args.command.or_else(|| cfg.command.clone());
    let timeout = args.timeout.or(cfg.timeout).unwrap_or(0);
    let interactive = args.interactive || cfg.interactive.unwrap_or(false);
    let log_destination = if let Some(path) = args.log_file {
        cmd::exec::LogDestination::File(path)
    } else if interactive || facts.terminal {
        cmd::exec::LogDestination::SessionFile
    } else {
        cmd::exec::LogDestination::Stderr
    };

    let mut allow_hosts = args.allow_hosts;
    allow_hosts.extend(cfg.network.allow.clone());
    allow_hosts.extend(facts.claude_hosts);
    for host in &allow_hosts {
        if let Some(e) = redan::host::entry_error(host) {
            return Err(Failure::from(format!("error: {e}")));
        }
    }
    config::check_files(&cfg.files.hide, &cfg.files.read_only)
        .map_err(|e| Failure::from(format!("error: {e}")))?;

    let mut forwards = args.forwards;
    forwards.extend(cfg.network.forward.clone());
    let mut mounts = args.mounts;
    mounts.extend(cfg.mount_specs());
    cmd::exec::check_specs(&secrets, &mounts, &forwards)?;
    // A secret is only useful with its hosts, so you don't have to allow them
    // yourself.
    for spec in &secrets {
        for host in cmd::exec::secret_spec_hosts(spec) {
            if !allow_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
                allow_hosts.push(host);
            }
        }
    }

    let mut warnings = Vec::new();
    if args.browser {
        warnings.push(
            "--browser isn't isolated: Chrome runs as you, so the agent can read and write \
             your files and reach hosts outside the allowlist"
                .to_string(),
        );
    }
    let rootfs = rootfs_for(image_name.as_deref(), rootfs, image, &mut warnings)?;
    let command = command.unwrap_or_else(|| {
        if interactive {
            "/bin/sh".to_string()
        } else {
            "echo 'no command specified; use: redan exec --image <name> -- <command>'".to_string()
        }
    });

    let request = cmd::exec::LaunchRequest {
        agent,
        project: facts.cwd,
        rootfs,
        command,
        interactive,
        timeout_secs: timeout,
        secret_specs: secrets,
        allow_host_specs: allow_hosts,
        named_hosts,
        forward_specs: forwards,
        mount_specs: mounts,
        audit_log_path: args.audit_log.or_else(|| cfg.audit_log.clone()),
        image_name,
        guest_env: cfg.env.clone(),
        discover: args.discover,
        session_name: args.name,
        run_as: args.run_as.or(base_run_as),
        stage_files,
        hide: cfg.files.hide,
        read_only: cfg.files.read_only,
        browser: args.browser,
        ssh: true,
        deny_git_push: false,
    };
    Ok(Plan {
        request,
        log_destination,
        warnings,
    })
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

/// Resolve which agent `redan run` should launch. Fails with a message
/// saying what to do if the slug is unknown, the agent lacks credentials, or
/// no agent could be auto-detected.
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
    let mut auto = resolve_run_target(args.agent.as_deref(), dirs)?;

    // Trust-gate the project redan.toml before any messages or image build,
    // so an untrusted config stops here cleanly instead of after a wall of
    // setup output. load_config refuses if the config needs trust it doesn't
    // have.
    let mut already_allowed = auto.config.network.allow.clone();
    already_allowed.extend(auto.git_hosts.clone());
    already_allowed.extend(args.allow_hosts.clone());
    let project_config = if auto.stage_files.is_empty() {
        cmd::trust::load_config(None, dirs)?
    } else {
        cmd::trust::load_config(Some(&already_allowed), dirs)?
    };

    build_image_if_needed(&auto, dirs)?;
    for msg in &auto.messages {
        eprintln!("  {msg}");
    }
    let mut named_hosts = auto.config.hosts();
    allow_git_remote_hosts(&mut auto, policy);

    // The agent profile is a set of defaults; a project redan.toml layers on
    // top (overriding on conflict), then CLI flags override both in `launch`.
    // Precedence: agent defaults < redan.toml < CLI. With no redan.toml the
    // merge is a no-op.
    let config = match project_config {
        Some((path, project, source)) => {
            eprintln!("config: {}", path.display());
            if source == config::ConfigSource::User {
                named_hosts.extend(project.hosts());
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

    let base = Base {
        config,
        agent: Some(auto.agent.to_string()),
        run_as: auto.run_as.map(Into::into),
        stage_files: auto.stage_files,
        named_hosts,
    };
    launch(
        base,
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
            log_file: None, // only `redan exec` has the flag
            forwards: args.forwards,
            discover: args.discover,
            mode: LaunchMode::from_detach_flag(args.detach),
            name: args.name,
            run_as: None, // the agent's run_as comes from the base
            browser: args.browser,
        },
        policy,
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
    use std::path::PathBuf;

    use super::*;

    fn facts() -> Facts {
        Facts {
            cwd: "/home/you/project".into(),
            cli_secrets: Vec::new(),
            claude_hosts: Vec::new(),
            terminal: false,
        }
    }

    /// Every image exists at `/images/<name>` and is a day old.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the shape plan takes for an image lookup, which can fail"
    )]
    fn images(name: &str) -> Result<ImageLookup, String> {
        Ok(ImageLookup {
            path: PathBuf::from("/images").join(name),
            exists: true,
            age_days: Some(1),
        })
    }

    fn with_image(name: &str) -> Base {
        Base::plain(config::Config {
            image: Some(name.into()),
            ..config::Config::default()
        })
    }

    fn refusal(result: Result<Plan, Failure>) -> String {
        match result {
            Ok(_) => panic!("the plan went through"),
            Err(failure) => failure.to_string(),
        }
    }

    #[test]
    fn left_out_warning_names_hosts_nobody_else_allows() {
        let hosts = |names: &[&str]| -> Vec<String> {
            names.iter().map(|name| (*name).to_string()).collect()
        };

        let warning = left_out_warning(
            &hosts(&["a.example", "api.b.example", "c.example"]),
            &hosts(&["a.example"]),
            &hosts(&["*.b.example"]),
        );
        assert!(
            warning.unwrap().starts_with("not allowing c.example from"),
            "only c.example is left out"
        );

        let many: Vec<String> = (0..8).map(|n| format!("h{n}.example")).collect();
        assert!(
            left_out_warning(&many, &[], &[])
                .unwrap()
                .contains("h4.example and 3 more from")
        );
        assert_eq!(left_out_warning(&many, &many, &[]), None);
    }

    #[test]
    fn your_flags_win_over_the_config() {
        let base = Base::plain(config::Config {
            image: Some("from-config".into()),
            command: Some("config-command".into()),
            timeout: Some(60),
            audit_log: Some("/config.jsonl".into()),
            ..config::Config::default()
        });
        let args = ExecArgs {
            image_name: Some("from-flag".into()),
            command: Some("flag-command".into()),
            timeout: Some(120),
            audit_log: Some("/flag.jsonl".into()),
            ..ExecArgs::default()
        };

        let request = plan(base, args, facts(), images).unwrap().request;

        assert_eq!(request.image_name.as_deref(), Some("from-flag"));
        assert_eq!(request.rootfs, "/images/from-flag");
        assert_eq!(request.command, "flag-command");
        assert_eq!(request.timeout_secs, 120);
        assert_eq!(request.audit_log_path.as_deref(), Some("/flag.jsonl"));
    }

    #[test]
    fn the_config_fills_in_what_your_flags_leave_out() {
        let base = Base::plain(config::Config {
            image: Some("from-config".into()),
            timeout: Some(60),
            interactive: Some(true),
            ..config::Config::default()
        });

        let planned = plan(base, ExecArgs::default(), facts(), images).unwrap();

        assert_eq!(planned.request.image_name.as_deref(), Some("from-config"));
        assert_eq!(planned.request.timeout_secs, 60);
        assert!(planned.request.interactive);
        assert_eq!(planned.request.command, "/bin/sh");
        assert!(planned.log_destination == cmd::exec::LogDestination::SessionFile);
    }

    #[test]
    fn a_log_file_takes_the_session_logs_in_a_terminal_too() {
        let args = ExecArgs {
            log_file: Some("exec.log".into()),
            ..ExecArgs::default()
        };
        let facts = Facts {
            terminal: true,
            ..facts()
        };

        let planned = plan(with_image("i"), args, facts, images).unwrap();

        assert!(planned.log_destination == cmd::exec::LogDestination::File("exec.log".into()));
    }

    #[test]
    fn a_session_has_no_time_limit_unless_you_set_one() {
        let request = plan(with_image("i"), ExecArgs::default(), facts(), images)
            .unwrap()
            .request;

        assert_eq!(request.timeout_secs, 0);
        assert!(request.command.starts_with("echo 'no command specified"));
    }

    #[test]
    fn a_mount_of_a_hidden_folder_is_refused_however_you_name_it() {
        let dir = tempfile::tempdir().unwrap();
        let project = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(project.join("app/secrets/keys")).unwrap();
        std::fs::create_dir(project.join("docs")).unwrap();
        std::os::unix::fs::symlink("app/secrets", project.join("link")).unwrap();
        let refused = |source: &str| {
            let request = cmd::exec::LaunchRequest {
                project: project.clone(),
                hide: vec!["secrets".into()],
                mount_specs: vec![format!("{}:/mnt", project.join(source).display())],
                ..cmd::exec::LaunchRequest::default()
            };
            refuse_hidden_mounts(&request).is_err()
        };

        for source in [
            "app/secrets",
            "app/secrets/keys",
            "docs/../app/secrets",
            "link",
        ] {
            assert!(refused(source), "{source}");
        }
        assert!(!refused("docs"));
    }

    #[test]
    fn hosts_from_your_flags_the_config_claude_and_secrets_add_up() {
        let base = Base::plain(config::Config {
            image: Some("i".into()),
            network: config::NetworkConfig {
                allow: vec!["config.example".into()],
                ..config::NetworkConfig::default()
            },
            ..config::Config::default()
        });
        let args = ExecArgs {
            allow_hosts: vec!["flag.example".into()],
            ..ExecArgs::default()
        };
        let facts = Facts {
            claude_hosts: vec!["claude.example".into()],
            cli_secrets: vec!["TOKEN=t:secret.example".into()],
            ..facts()
        };

        let request = plan(base, args, facts, images).unwrap().request;

        assert_eq!(
            request.allow_host_specs,
            [
                "flag.example",
                "config.example",
                "claude.example",
                "secret.example"
            ]
        );
        // Only what you typed counts as named by you, not the project's
        // config or Claude Code's settings.
        assert_eq!(request.named_hosts, ["flag.example", "secret.example"]);
        assert_eq!(request.secret_specs, ["TOKEN=t:secret.example"]);
    }

    #[test]
    fn an_allowlist_entry_that_is_not_a_host_is_refused() {
        let args = ExecArgs {
            allow_hosts: vec!["10.0.0.5".into()],
            ..ExecArgs::default()
        };

        let error = refusal(plan(with_image("i"), args, facts(), images));

        assert!(
            error.contains("is an IP address, which never matches"),
            "{error}"
        );
    }

    #[test]
    fn files_rules_that_unprotect_or_do_not_parse_are_refused() {
        for (hide, error) in [
            ("!.git/hooks", "[files] patterns can't start with `!`"),
            ("a[", "error: [files] has an"),
        ] {
            let base = Base::plain(config::Config {
                image: Some("i".into()),
                files: config::FilesConfig {
                    hide: vec![hide.into()],
                    ..config::FilesConfig::default()
                },
                ..config::Config::default()
            });

            let refused = refusal(plan(base, ExecArgs::default(), facts(), images));

            assert!(refused.contains(error), "{hide}: {refused}");
        }
    }

    #[test]
    fn a_missing_image_is_refused_and_a_stale_one_warned_about() {
        let missing = |name: &str| {
            Ok(ImageLookup {
                path: PathBuf::from("/images").join(name),
                exists: false,
                age_days: None,
            })
        };
        let stale = |name: &str| {
            Ok(ImageLookup {
                path: PathBuf::from("/images").join(name),
                exists: true,
                age_days: Some(31),
            })
        };

        let error = refusal(plan(
            with_image("old"),
            ExecArgs::default(),
            facts(),
            missing,
        ));
        let planned = plan(with_image("old"), ExecArgs::default(), facts(), stale).unwrap();

        assert_eq!(
            error,
            "image 'old' not found. Run: redan image create old ..."
        );
        assert_eq!(
            planned.warnings,
            ["image 'old' is 31 days old. Run: redan image update old"]
        );
    }

    #[test]
    fn a_secrets_host_that_is_already_allowed_is_not_added_again() {
        let args = ExecArgs {
            allow_hosts: vec!["API.example".into()],
            ..ExecArgs::default()
        };
        let facts = Facts {
            cli_secrets: vec!["TOKEN=t:api.example".into()],
            ..facts()
        };

        let request = plan(with_image("i"), args, facts, images).unwrap().request;

        assert_eq!(request.allow_host_specs, ["API.example"]);
    }

    #[test]
    fn a_forward_to_a_privileged_port_adds_a_warning() {
        let warnings = forward_warnings(&["8631:631".into(), "5432".into()]).unwrap();

        assert_eq!(
            warnings,
            ["forwarding to privileged host port 631, make sure this is intentional"]
        );
    }

    #[test]
    fn a_browser_session_warns_that_it_is_not_isolated() {
        let args = ExecArgs {
            browser: true,
            ..ExecArgs::default()
        };

        let warnings = plan(with_image("i"), args, facts(), images)
            .unwrap()
            .warnings;

        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with("--browser isn't isolated"),
            "{warnings:?}"
        );
    }

    #[test]
    fn a_launch_needs_an_image_or_a_rootfs() {
        let rootfs = ExecArgs {
            rootfs: Some("/srv/rootfs".into()),
            ..ExecArgs::default()
        };

        let error = refusal(plan(
            Base::plain(config::Config::default()),
            ExecArgs::default(),
            facts(),
            images,
        ));
        let request = plan(
            Base::plain(config::Config::default()),
            rootfs,
            facts(),
            images,
        )
        .unwrap()
        .request;

        assert!(error.starts_with("no image specified."), "{error}");
        assert_eq!(request.rootfs, "/srv/rootfs");
    }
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
