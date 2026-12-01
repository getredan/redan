use clap::Parser;
use env_logger::Env;
use redan::config;
use redan::dirs::Dirs;
use redan::image;
use redan::session;

mod cmd;

const fn redan_banner() -> &'static str {
    r"
 ____  _____ ____    _    _   _
|  _ \| ____|  _ \  / \  | \ | |
| |_) |  _| | | | |/ _ \ |  \| |
|  _ <| |___| |_| / ___ \| |\  |
|_| \_\_____|____/_/   \_\_| \_|

Secure AI agent sandbox with network-layer secret injection"
}

/// Point stderr (fd 2) at `file`. The file stays open and owned by the caller.
fn redirect_stderr_to(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;

    // SAFETY: `dup2(oldfd, newfd)` needs `oldfd` to be an open descriptor.
    // `file.as_raw_fd()` stays open for as long as the borrowed `file` lives,
    // which outlasts the call. `newfd` is STDERR_FILENO, which `dup2` closes
    // and replaces atomically, and nothing in this process holds an owned
    // handle to fd 2 that could double-close it.
    let ret = unsafe { libc::dup2(file.as_raw_fd(), libc::STDERR_FILENO) };
    if ret == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn init_logging(log_file: Option<&str>) {
    let env = Env::default().default_filter_or("info");
    let mut builder = env_logger::Builder::from_env(env);
    if let Some(path) = log_file {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap_or_else(|e| {
                eprintln!("cannot open log file {path}: {e}");
                std::process::exit(1);
            });
        if let Err(e) = redirect_stderr_to(&file) {
            eprintln!("cannot redirect stderr to log file {path}: {e}");
        }
        builder.target(env_logger::Target::Pipe(Box::new(file)));
    }
    // try_init: no-op if logger already initialized (interactive re-init)
    builder.try_init().ok();
}

/// Redirect stderr to a log file (for interactive mode).
fn redirect_logs_to_file(path: &std::path::Path) {
    if let Ok(file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        && let Err(e) = redirect_stderr_to(&file)
    {
        eprintln!("cannot redirect stderr to the session log: {e}");
    }
}

#[derive(Parser)]
#[command(
    name = "redan",
    version,
    about = redan_banner(),
    long_about = redan_banner(),
)]
enum Cli {
    /// Check system readiness and validate configs
    Doctor {
        /// Validate a secret spec (same format as --secret for exec)
        #[arg(long = "secret", value_name = "SPEC")]
        secrets: Vec<String>,

        /// Read secret specs from file for validation
        #[arg(long, value_name = "PATH")]
        secret_file: Option<String>,

        /// Check a specific image exists and is valid
        #[arg(long)]
        image: Option<String>,
    },

    /// Run a command in a sandboxed microVM
    Exec {
        /// Named image to use (from `redan image create`).
        /// Mutually exclusive with --rootfs.
        #[arg(long, conflicts_with = "rootfs")]
        image: Option<String>,

        /// Root filesystem path (for manual rootfs management).
        #[arg(long)]
        rootfs: Option<String>,

        /// Shell command to run in the guest.
        /// If omitted in interactive mode, defaults to /bin/sh.
        #[arg(long, short = 'c')]
        command: Option<String>,

        /// Interactive mode: attach terminal to guest console.
        #[arg(long, short = 'i')]
        interactive: bool,

        /// Proxy timeout in seconds (0 = no timeout, wait for VM exit).
        /// Default: 3600
        #[arg(long)]
        timeout: Option<u64>,

        /// Inject a secret: `ENV_VAR=real_value:host1,host2`
        ///
        /// Multiple hosts: separate with commas (not colons).
        /// Values may contain colons (last colon separates value from hosts).
        /// Visible in ps output; prefer --secret-file for sensitive environments.
        /// The real value is replaced with a placeholder in the guest.
        /// The proxy injects the real value only for requests to allowed hosts.
        #[arg(long = "secret", short = 's', value_name = "SPEC")]
        secrets: Vec<String>,

        /// Read secret specs from a file (one per line, same format as --secret).
        /// Lines starting with # are comments. Empty lines are skipped.
        /// Avoids exposing secrets in process listings.
        #[arg(long, value_name = "PATH")]
        secret_file: Option<String>,

        /// Allow outbound HTTPS to a host or a *.domain pattern. Default: deny
        /// all. Hosts from --secret specs are included automatically.
        /// Use '*' to allow all outbound connections.
        #[arg(long = "allow-host", value_name = "HOST")]
        allow_hosts: Vec<String>,

        /// Forward a guest TCP port to host localhost.
        /// Format: PORT (same port both sides) or `GUEST_PORT:HOST_PORT`.
        /// The guest connects to the gateway IP on `GUEST_PORT`; redan
        /// relays to `127.0.0.1:HOST_PORT`.
        #[arg(long = "forward", value_name = "SPEC")]
        forwards: Vec<String>,

        /// Mount a host directory into the guest via virtio-fs.
        /// Format: /host/path:/guest/path (default guest path: /workspace)
        #[arg(long = "mount", short = 'm', value_name = "HOST:GUEST")]
        mounts: Vec<String>,

        /// Write structured audit events to a JSON-lines file.
        /// Records: connections, injections, scrubs, rejections.
        #[arg(long, value_name = "PATH")]
        audit_log: Option<String>,

        /// Write proxy/VM logs to a file instead of stderr.
        /// Useful in interactive mode where stderr interleaves with the TUI.
        #[arg(long, value_name = "PATH")]
        log_file: Option<String>,

        /// Discover mode: allow all connections, print observed hosts at exit.
        /// Run once to find out what hosts the agent needs, then lock down.
        #[arg(long)]
        discover: bool,

        /// Launch headless Chrome on the host with CDP access from the guest.
        /// Chrome's outbound traffic goes through an allowlist proxy (same
        /// hosts as `--allow-host`). The guest sees `REDAN_BROWSER=1`,
        /// `REDAN_BROWSER_HOST`, and `REDAN_BROWSER_CDP_PORT` env vars.
        #[arg(long)]
        browser: bool,

        /// Run session in the background. Use `redan attach` to reconnect.
        #[arg(long, short = 'd')]
        detach: bool,

        /// Name this session for easy reference (e.g., `redan attach my-agent`).
        #[arg(long)]
        name: Option<String>,
    },

    /// Launch a coding agent in a sandbox (claude, pi, opencode). Zero-config.
    ///
    /// `redan run` picks the agent's image, command, auth, and network
    /// policy for you. Omit the agent name to auto-detect. For full manual
    /// control over image and command, use `redan exec` instead.
    Run {
        /// Agent to launch (e.g. `claude`, `pi`). Omit to auto-detect.
        agent: Option<String>,

        /// Allow outbound HTTPS to a host or a *.domain pattern (in addition
        /// to the agent's own). Use '*' to allow all outbound connections.
        #[arg(long = "allow-host", value_name = "HOST")]
        allow_hosts: Vec<String>,

        /// Launch headless Chrome on the host with CDP access from the guest.
        #[arg(long)]
        browser: bool,

        /// Mount a host directory into the guest via virtio-fs.
        #[arg(long = "mount", short = 'm', value_name = "HOST:GUEST")]
        mounts: Vec<String>,

        /// Forward a guest TCP port to host localhost (PORT or GUEST:HOST).
        #[arg(long = "forward", value_name = "SPEC")]
        forwards: Vec<String>,

        /// Inject a secret: `ENV_VAR=real_value:host1,host2`
        #[arg(long = "secret", short = 's', value_name = "SPEC")]
        secrets: Vec<String>,

        /// Read secret specs from a file (one per line).
        #[arg(long, value_name = "PATH")]
        secret_file: Option<String>,

        /// Write structured audit events to a JSON-lines file.
        #[arg(long, value_name = "PATH")]
        audit_log: Option<String>,

        /// Proxy timeout in seconds (0 = wait for VM exit).
        #[arg(long)]
        timeout: Option<u64>,

        /// Discover mode: allow all connections, print observed hosts at exit.
        #[arg(long)]
        discover: bool,

        /// Run session in the background. Use `redan attach` to reconnect.
        #[arg(long, short = 'd')]
        detach: bool,

        /// Name this session for easy reference.
        #[arg(long)]
        name: Option<String>,

        /// Extra arguments appended to the agent command (after `--`).
        #[arg(last = true)]
        extra: Vec<String>,
    },

    /// Attach to a running session
    Attach {
        /// Session ID or name (default: most recent running session)
        session: Option<String>,
    },

    /// Stop a running session
    Stop {
        /// Session ID or name (default: most recent running session)
        session: Option<String>,
    },

    /// Manage rootfs images
    Image {
        #[command(subcommand)]
        action: ImageAction,
    },

    /// Manage execution sessions
    Sessions {
        #[command(subcommand)]
        action: Option<SessionAction>,
    },

    /// View a session's audit event stream (logfmt; `--json` for raw events)
    Logs {
        /// Session ID or name (default: most recent)
        session: Option<String>,
        /// Follow the log live as new events arrive
        #[arg(short, long)]
        follow: bool,
        /// Print raw JSON events instead of logfmt (for piping to `jq`)
        #[arg(long)]
        json: bool,
    },

    /// Internal: daemon process for detached sessions. Not user-facing.
    #[command(hide = true)]
    Daemon {
        /// Session ID to run
        #[arg(long)]
        session: String,
    },

    /// Generate redan.toml and image config for a project
    Init {
        /// Generate Claude Code devcontainer and config
        #[arg(long)]
        claude: bool,
    },

    /// Review and trust a redan.toml so redan will act on it
    ///
    /// A working-directory redan.toml that reads host env vars or Vault, mounts
    /// host paths, sets a rootfs, forwards host ports, writes host logs, or
    /// turns the network allowlist off must be trusted first. Trust is a
    /// machine-local record keyed by the file's contents, so editing the file
    /// requires trusting it again.
    Trust {
        /// Path to the config (default: ./redan.toml)
        path: Option<String>,
    },

    /// Store an agent's credential so redan can use it without an env var
    ///
    /// Asks for the token without echoing it and writes it to
    /// ~/.config/redan/credentials/<NAME>, readable only by you. An env var
    /// that's set still wins over the stored credential.
    Login {
        /// The agent (claude, pi, opencode)
        agent: String,

        /// Which of the agent's credentials to store, like
        /// `ANTHROPIC_API_KEY` (default: `CLAUDE_CODE_OAUTH_TOKEN` for claude)
        #[arg(long, value_name = "NAME")]
        env: Option<String>,
    },

    /// Remove a redan.toml from the trust store
    Untrust {
        /// Path to the config (default: ./redan.toml)
        path: Option<String>,
    },

    /// Serve a session's project filter. A session starts this itself.
    #[command(hide = true)]
    FuseFilter,
}

#[derive(clap::Subcommand)]
enum SessionAction {
    /// Show details for a session
    Show { id: String },
    /// Remove session(s). No ID = remove all exited sessions.
    Remove { id: Option<String> },
}

#[derive(clap::Subcommand)]
enum ImageAction {
    /// Create an Alpine-based image with specified packages
    Create {
        /// Image name
        name: String,
        /// APK packages to install
        #[arg(long = "packages", value_delimiter = ' ')]
        packages: Vec<String>,
        /// Extra commands to run in the build VM
        #[arg(long = "run", value_name = "CMD")]
        run_commands: Vec<String>,
    },
    /// List available images
    List,
    /// Remove an image
    Remove { name: String },
    /// Rebuild an image from its original source
    Update { name: String },
    /// Import from Docker image, Dockerfile, or devcontainer
    Import {
        /// Image name to create
        name: String,
        /// Docker image to import (e.g., ubuntu:24.04)
        #[arg(long)]
        from: Option<String>,
        /// Dockerfile to build and import
        #[arg(long)]
        dockerfile: Option<String>,
        /// Devcontainer directory or JSON path
        #[arg(long)]
        devcontainer: Option<String>,
        /// Replace existing image if it already exists
        #[arg(long, short = 'f')]
        force: bool,
    },
}

#[expect(
    clippy::too_many_lines,
    reason = "one match arm per subcommand that unpacks clap fields into a handler call"
)]
fn main() {
    redan::ensure_crypto_provider();

    let cli = Cli::parse();

    let log_file = match &cli {
        Cli::Exec { log_file, .. } => log_file.clone(),
        _ => None,
    };
    init_logging(log_file.as_deref());
    if matches!(cli, Cli::FuseFilter) {
        std::process::exit(cmd::filter::serve());
    }
    let dirs = Dirs::current().unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(1);
    });
    // `redan doctor` reports a broken policy instead of stopping on it.
    let policy = match cli {
        Cli::Doctor { .. } | Cli::FuseFilter => None,
        _ => cmd::policy::load(),
    };

    match cli {
        Cli::Doctor {
            secrets,
            secret_file,
            image,
        } => {
            let all_secrets = cmd::exec::collect_secret_specs(&secrets, secret_file.as_deref());
            cmd::doctor::run(&all_secrets, image.as_deref(), &dirs);
        }
        Cli::Exec {
            image: image_name,
            rootfs,
            command,
            interactive,
            timeout,
            secrets,
            secret_file,
            allow_hosts,
            forwards,
            mounts,
            audit_log,
            log_file: _,
            browser,
            discover,
            detach,
            name,
        } => {
            exec_command(
                ExecArgs {
                    image_name,
                    rootfs,
                    command,
                    interactive,
                    timeout,
                    secrets,
                    secret_file,
                    allow_hosts,
                    mounts,
                    audit_log,
                    forwards,
                    discover,
                    mode: LaunchMode::from_detach_flag(detach),
                    name,
                    run_as: None,
                    browser,
                },
                policy.as_ref(),
                &dirs,
            );
        }
        Cli::Run {
            agent,
            allow_hosts,
            browser,
            mounts,
            forwards,
            secrets,
            secret_file,
            audit_log,
            timeout,
            discover,
            detach,
            name,
            extra,
        } => {
            run_command(
                RunArgs {
                    agent,
                    allow_hosts,
                    browser,
                    mounts,
                    forwards,
                    secrets,
                    secret_file,
                    audit_log,
                    timeout,
                    discover,
                    detach,
                    name,
                    extra,
                },
                policy.as_ref(),
                &dirs,
            );
        }
        Cli::Attach { session } => attach_session(session.as_deref(), &dirs),
        Cli::Stop { session } => stop_session(session.as_deref(), &dirs),
        Cli::Daemon { session } => run_daemon(&session, policy.as_ref(), &dirs),

        Cli::Image { action } => match action {
            ImageAction::Create {
                name,
                packages,
                run_commands,
            } => {
                if packages.is_empty() && run_commands.is_empty() {
                    eprintln!(
                        "warning: creating image with no packages or commands. Use --packages or --run."
                    );
                }
                match image::create(&name, &packages, &run_commands, &dirs) {
                    Ok(_) => {}
                    Err(e) => {
                        eprintln!("image create failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
            ImageAction::List => {
                let images = image::list(&dirs);
                if images.is_empty() {
                    eprintln!(
                        "no images. Create one with: redan image create <name> --packages 'nodejs npm'"
                    );
                } else {
                    for name in images {
                        let Ok(path) = image::image_path(&name, &dirs) else {
                            continue;
                        };
                        let size = cmd::doctor::dir_size(&path);
                        let age = redan::image_meta::ImageMeta::load(&path)
                            .and_then(|m| m.age_days())
                            .map_or(String::new(), |d| format!("  ({d}d ago)"));
                        println!("{name:20} {}{}", cmd::doctor::humanize_bytes(size), age);
                    }
                }
            }
            ImageAction::Update { name } => update_image(&name, &dirs),
            ImageAction::Remove { name } => match image::remove(&name, &dirs) {
                Ok(()) => eprintln!("removed image '{name}'"),
                Err(e) => {
                    eprintln!("remove failed: {e}");
                    std::process::exit(1);
                }
            },
            ImageAction::Import {
                name,
                from,
                dockerfile,
                devcontainer,
                force,
            } => {
                let result = import_image(&name, from, dockerfile, devcontainer, force, &dirs);
                if let Err(e) = result {
                    eprintln!("import failed: {e}");
                    std::process::exit(1);
                }
            }
        },
        Cli::Logs {
            session,
            follow,
            json,
        } => cmd::logs::run(session.as_deref(), follow, json, &dirs),
        Cli::Init { claude } => cmd::init::run(claude),
        Cli::Login { agent, env } => {
            std::process::exit(cmd::login::run(&agent, env.as_deref(), &dirs))
        }
        Cli::Trust { path } => cmd::trust::trust_cmd(path.as_deref(), &dirs),
        Cli::Untrust { path } => cmd::trust::untrust_cmd(path.as_deref(), &dirs),
        // Served above, before the directories it doesn't need.
        Cli::FuseFilter => {}
        Cli::Sessions { action } => match action {
            None => {
                let sessions = session::list_sessions(&dirs);
                if sessions.is_empty() {
                    eprintln!("no sessions. Run: redan exec");
                } else {
                    for s in &sessions {
                        let status = session_status_label(s);
                        let name = s.name.as_deref().unwrap_or("");
                        let image = s.image.as_deref().unwrap_or("-");
                        if name.is_empty() {
                            println!("{}  {:10} {:20} {}", s.id, status, image, s.started_at);
                        } else {
                            println!(
                                "{}  {:10} {:20} {} ({})",
                                s.id, status, image, s.started_at, name,
                            );
                        }
                    }
                }
            }
            Some(SessionAction::Show { id }) => {
                if !session::valid_session_id(&id) {
                    eprintln!("invalid session ID: {id}");
                    std::process::exit(1);
                }
                let dir = session::session_dir(&id, &dirs);
                let meta_path = dir.join("meta.json");
                if let Ok(content) = std::fs::read_to_string(&meta_path) {
                    let meta: session::SessionMeta =
                        serde_json::from_str(&content).unwrap_or_else(|e| {
                            eprintln!("corrupt session metadata: {e}");
                            std::process::exit(1);
                        });
                    println!("session:  {}", meta.id);
                    println!("status:   {}", session_status_label(&meta));
                    println!("image:    {}", meta.image.as_deref().unwrap_or("-"));
                    println!("command:  {}", meta.command.as_deref().unwrap_or("-"));
                    println!("started:  {}", meta.started_at);
                    if let Some(pid) = meta.pid {
                        println!("pid:      {pid}");
                    }
                    println!("files:");
                    if let Ok(entries) = std::fs::read_dir(&dir) {
                        for entry in entries.flatten() {
                            let name = entry.file_name();
                            let size = entry.metadata().map_or(0, |m| m.len());
                            println!("  {} ({size} bytes)", name.to_string_lossy());
                        }
                    }
                } else {
                    eprintln!("session {id} not found");
                    std::process::exit(1);
                }
            }
            Some(SessionAction::Remove { id }) => {
                if let Some(id) = id {
                    if !session::valid_session_id(&id) {
                        eprintln!("invalid session ID: {id}");
                        std::process::exit(1);
                    }
                    let dir = session::session_dir(&id, &dirs);
                    if dir.exists() {
                        std::fs::remove_dir_all(&dir).unwrap_or_else(|e| {
                            eprintln!("cannot remove session {id}: {e}");
                            std::process::exit(1);
                        });
                        eprintln!("removed session {id}");
                    } else {
                        eprintln!("session {id} not found");
                        std::process::exit(1);
                    }
                } else {
                    let sessions = session::list_sessions(&dirs);
                    let mut removed = 0;
                    for s in &sessions {
                        let is_dead = matches!(
                            s.status,
                            session::SessionStatus::Finished | session::SessionStatus::Failed
                        ) || (matches!(s.status, session::SessionStatus::Running)
                            && !s.is_alive());
                        if is_dead {
                            let dir = session::session_dir(&s.id, &dirs);
                            if std::fs::remove_dir_all(&dir).is_ok() {
                                removed += 1;
                            }
                        }
                    }
                    eprintln!("removed {removed} exited session(s)");
                }
            }
        },
    }
}

/// Whether a session runs attached to this process or in a background daemon.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LaunchMode {
    Foreground,
    Detached,
}

impl LaunchMode {
    const fn from_detach_flag(detach: bool) -> Self {
        if detach {
            Self::Detached
        } else {
            Self::Foreground
        }
    }
}

struct ExecArgs {
    image_name: Option<String>,
    rootfs: Option<String>,
    command: Option<String>,
    interactive: bool,
    timeout: Option<u64>,
    secrets: Vec<String>,
    secret_file: Option<String>,
    allow_hosts: Vec<String>,
    mounts: Vec<String>,
    audit_log: Option<String>,
    forwards: Vec<String>,
    discover: bool,
    mode: LaunchMode,
    name: Option<String>,
    run_as: Option<String>,
    browser: bool,
}

fn exec_command(args: ExecArgs, policy: Option<&redan::policy::Loaded>, dirs: &Dirs) {
    let config_file = cmd::trust::load_config(dirs);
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
            build_image_if_needed(&auto, dirs);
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
            eprintln!("    redan image list    show available images");
            std::process::exit(1);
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
    );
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
fn build_image_if_needed(auto: &redan::auto_detect::AutoDetected, dirs: &Dirs) {
    if !auto.needs_image_build {
        return;
    }
    let image_name = auto.config.image.as_deref().unwrap_or("unknown");
    eprintln!("Building {image_name} image (this may take a minute)...");
    match build_bundled_image(image_name, dirs) {
        Ok(_) => eprintln!("Image {image_name} built successfully."),
        Err(e) => {
            eprintln!("error: failed to build {image_name} image: {e}");
            std::process::exit(1);
        }
    }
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
) {
    let run_as = args.run_as.or(detected_run_as);
    if let Some(loaded) = policy
        && let Err(e) = cmd::policy::check_typed(loaded, &args.allow_hosts, &args.forwards)
    {
        eprintln!("error: {e}");
        std::process::exit(1);
    }

    let mut all_secrets =
        cmd::exec::collect_secret_specs(&args.secrets, args.secret_file.as_deref());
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
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
    if let Some(pattern) = cfg
        .files
        .hide
        .iter()
        .chain(&cfg.files.read_only)
        .find(|pattern| pattern.starts_with('!'))
    {
        eprintln!(
            "error: [files] patterns can't start with `!`, since that would make a path redan \
             keeps read-only writable: {pattern:?}"
        );
        std::process::exit(1);
    }
    if let Err(e) = redan::filter::Rules::new(&cfg.files.hide, &cfg.files.read_only) {
        eprintln!("error: [files] has an {e}");
        std::process::exit(1);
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
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };
            if !p.exists() {
                eprintln!("image '{name}' not found. Run: redan image create {name} ...");
                std::process::exit(1);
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
            eprintln!("  redan image list    show available images");
            std::process::exit(1);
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
    cmd::policy::apply_or_exit(policy, &mut request, dirs);
    if let Some(loaded) = policy {
        eprintln!("policy: {}", cmd::policy::describe(loaded));
    }
    if args.mode == LaunchMode::Detached {
        exec_detached(&request, dirs);
    } else {
        std::process::exit(cmd::exec::run(&request, None, log_destination, dirs));
    }
}

struct RunArgs {
    agent: Option<String>,
    allow_hosts: Vec<String>,
    browser: bool,
    mounts: Vec<String>,
    forwards: Vec<String>,
    secrets: Vec<String>,
    secret_file: Option<String>,
    audit_log: Option<String>,
    timeout: Option<u64>,
    discover: bool,
    detach: bool,
    name: Option<String>,
    extra: Vec<String>,
}

/// Resolve which agent `redan run` should launch. Exits with a helpful
/// message if the slug is unknown, the agent lacks credentials, or no
/// agent could be auto-detected.
fn resolve_run_target(agent: Option<&str>, dirs: &Dirs) -> redan::auto_detect::AutoDetected {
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
            eprintln!("    claude login                          (Claude Pro/Max/Team)");
            std::process::exit(1);
        };
        return auto;
    };

    match auto_detect::resolve_by_slug(slug, dirs) {
        Ok(auto) => auto,
        Err(ResolveError::Unknown) => {
            eprintln!(
                "unknown agent '{slug}'. Available: {}",
                auto_detect::agent_slugs().join(", ")
            );
            eprintln!("  Or run `redan run` with no agent to auto-detect.");
            std::process::exit(1);
        }
        Err(ResolveError::NoAuth(found)) => {
            eprintln!(
                "{} found, but no credentials in this environment.",
                found.name
            );
            print_agent_auth_hint(found);
            std::process::exit(1);
        }
    }
}

/// `redan run <agent>`: launch a named agent profile (or auto-detect when
/// no agent is given), then funnel into the shared `launch` path.
fn run_command(args: RunArgs, policy: Option<&redan::policy::Loaded>, dirs: &Dirs) {
    // Trust-gate the project redan.toml up front, before any agent setup,
    // messages, or image build, so an untrusted config stops here cleanly
    // instead of after a wall of setup output. load_config exits the process
    // if the config needs trust it doesn't have.
    let project_config = cmd::trust::load_config(dirs);

    let auto = resolve_run_target(args.agent.as_deref(), dirs);

    build_image_if_needed(&auto, dirs);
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
    );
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

/// Serializable exec config for passing to the daemon process.
fn exec_detached(request: &cmd::exec::LaunchRequest, dirs: &Dirs) {
    // Create session directory and write daemon config.
    // Directory is 0o700 and config file is 0o600 because the config
    // contains secret specs that are briefly on disk until the daemon
    // reads and deletes them.
    let session_id = session::new_id();
    let session_dir = session::session_dir(&session_id, dirs);
    std::fs::create_dir_all(&session_dir).unwrap_or_else(|e| {
        eprintln!("cannot create session dir: {e}");
        std::process::exit(1);
    });
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&session_dir, std::fs::Permissions::from_mode(0o700));
    }

    let config_path = session_dir.join("daemon_config.json");
    let config_json = serde_json::to_string(request).unwrap_or_else(|e| {
        eprintln!("cannot serialize daemon config: {e}");
        std::process::exit(1);
    });
    {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        opts.open(&config_path)
            .and_then(|mut f| f.write_all(config_json.as_bytes()))
            .unwrap_or_else(|e| {
                eprintln!("cannot write daemon config: {e}");
                std::process::exit(1);
            });
    }

    // Spawn daemon process. If anything fails before the child starts,
    // clean up the session dir (it contains daemon_config.json with secret specs).
    let cleanup_and_exit = |msg: &str, err: &dyn std::fmt::Display| -> ! {
        eprintln!("{msg}: {err}");
        let _ = std::fs::remove_dir_all(&session_dir);
        std::process::exit(1);
    };

    let exe = std::env::current_exe().unwrap_or_else(|e| {
        cleanup_and_exit("cannot find redan executable", &e);
    });

    let log_path = session_dir.join("redan.log");
    let log_file = std::fs::File::create(&log_path).unwrap_or_else(|e| {
        cleanup_and_exit("cannot create log file", &e);
    });

    let mut child = std::process::Command::new(exe)
        .arg("daemon")
        .arg("--session")
        .arg(&session_id)
        .stdin(std::process::Stdio::null())
        .stdout(log_file.try_clone().unwrap_or_else(|e| {
            cleanup_and_exit("cannot clone log file handle", &e);
        }))
        .stderr(log_file)
        .spawn()
        .unwrap_or_else(|e| {
            cleanup_and_exit("cannot spawn daemon", &e);
        });

    let daemon_pid = child.id();

    // Detach from child: parent exits soon, daemon gets reparented to init.
    // Spawn a thread to wait() so we don't leave a zombie if parent lingers.
    std::thread::spawn(move || {
        let _ = child.wait();
    });

    // Write initial session metadata
    let mut meta = session::SessionMeta::new(
        &session_id,
        request.image_name.as_deref(),
        Some(&request.command),
    );
    meta.pid = Some(daemon_pid);
    meta.name.clone_from(&request.session_name);
    if let Some(p) = &request.audit_log_path {
        meta.set_audit_log(p);
    }
    if let Err(e) = meta.save(dirs) {
        eprintln!("warning: cannot save session metadata: {e}");
    }

    let name_display = request
        .session_name
        .as_deref()
        .map_or(String::new(), |n| format!(" ({n})"));
    eprintln!("session {session_id}{name_display} started (detached)");
    eprintln!("  redan logs {session_id} -f  tail logs");
    eprintln!("  redan stop {session_id}     stop session");
}

fn run_daemon(session_id: &str, policy: Option<&redan::policy::Loaded>, dirs: &Dirs) {
    if !session::valid_session_id(session_id) {
        eprintln!("invalid session ID: {session_id}");
        std::process::exit(1);
    }
    let session_dir = session::session_dir(session_id, dirs);
    let config_path = session_dir.join("daemon_config.json");

    // Open the file, then unlink it before reading. The fd keeps the
    // data accessible but the directory entry is gone, so a crash
    // between here and process exit can't leave secrets on disk.
    // Fail closed: if we can't unlink, don't proceed with secrets.
    let mut config_file = std::fs::File::open(&config_path).unwrap_or_else(|e| {
        eprintln!("cannot open daemon config: {e}");
        std::process::exit(1);
    });
    if let Err(e) = std::fs::remove_file(&config_path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("cannot remove daemon config: {e}");
        std::process::exit(1);
    }

    let mut config_json = String::new();
    std::io::Read::read_to_string(&mut config_file, &mut config_json).unwrap_or_else(|e| {
        eprintln!("cannot read daemon config: {e}");
        std::process::exit(1);
    });
    let mut request: cmd::exec::LaunchRequest =
        serde_json::from_str(&config_json).unwrap_or_else(|e| {
            eprintln!("invalid daemon config: {e}");
            std::process::exit(1);
        });
    // The daemon has no terminal; `redan attach` connects one later.
    request.interactive = false;
    cmd::policy::apply_or_exit(policy, &mut request, dirs);

    // Run the VM+proxy
    std::process::exit(cmd::exec::run(
        &request,
        Some(session_id),
        cmd::exec::LogDestination::Stderr,
        dirs,
    ));
}

fn attach_session(id_or_name: Option<&str>, dirs: &Dirs) {
    let mut meta = session::find_session(id_or_name, dirs).unwrap_or_else(|| {
        if let Some(q) = id_or_name {
            eprintln!("session '{q}' not found");
        } else {
            eprintln!("no sessions found");
        }
        std::process::exit(1);
    });

    if !meta.is_alive() {
        eprintln!("session {} is not running", meta.id);
        std::process::exit(1);
    }

    // The daemon may not have written the console socket path to meta.json yet.
    // Retry briefly (up to 3s) before giving up.
    let sock_path_str = 'retry: {
        for _ in 0..10 {
            if let Some(ref s) = meta.console_socket {
                break 'retry s.clone();
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
            // Reload meta in case the daemon updated it
            let meta_path = session::session_dir(&meta.id, dirs).join("meta.json");
            if let Ok(json) = std::fs::read_to_string(&meta_path)
                && let Ok(fresh) = serde_json::from_str::<session::SessionMeta>(&json)
            {
                meta = fresh;
            }
        }
        eprintln!(
            "session {} has no console socket (started without --detach?)",
            meta.id
        );
        std::process::exit(1);
    };

    let sock_path = std::path::Path::new(&sock_path_str);
    if !sock_path.exists() {
        eprintln!("console socket not found: {}", sock_path.display());
        std::process::exit(1);
    }

    eprintln!("attaching to session {} ...", meta.id);

    let stream = std::os::unix::net::UnixStream::connect(sock_path).unwrap_or_else(|e| {
        eprintln!("cannot connect to console: {e}");
        std::process::exit(1);
    });

    // Raw terminal mode for interactive I/O
    let _raw_guard = redan::terminal::RawTerminalGuard::enter().unwrap_or_else(|e| {
        eprintln!("cannot enter raw terminal mode: {e}");
        std::process::exit(1);
    });

    // Relay between stdin/stdout and the console socket
    let reader = stream.try_clone().unwrap_or_else(|e| {
        eprintln!("cannot clone socket: {e}");
        std::process::exit(1);
    });

    // Socket → stdout
    let stdout_thread = std::thread::spawn(move || {
        use std::io::Read;
        let mut reader = reader;
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    use std::io::Write;
                    let _ = std::io::stdout().write_all(&buf[..n]);
                    let _ = std::io::stdout().flush();
                }
            }
        }
    });

    // stdin → socket
    {
        use std::io::Read;
        let mut writer = stream;
        let mut buf = [0u8; 4096];
        loop {
            match std::io::stdin().read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    use std::io::Write;
                    if writer.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    }

    let _ = stdout_thread.join();
    eprintln!("\ndetached from session {}", meta.id);
}

/// Convert a pid read from session metadata into a value that is safe to pass
/// to `kill(2)`.
///
/// `kill(2)` gives non-positive pids group semantics: 0 signals our own
/// process group and -1 signals every process the user may signal. A pid
/// above `i32::MAX` would wrap into that range, so it is rejected, as is pid
/// 1 (init), which a session never owns.
fn kill_target(pid: u32) -> Result<libc::pid_t, String> {
    match libc::pid_t::try_from(pid) {
        Ok(target) if target > 1 => Ok(target),
        _ => Err(format!("invalid pid {pid} in session metadata")),
    }
}

/// Send `signal` to the single process `pid`.
///
/// `pid` comes from [`kill_target`], so it is always greater than 1.
fn send_signal(pid: libc::pid_t, signal: libc::c_int) -> std::io::Result<()> {
    debug_assert!(pid > 1);
    // SAFETY: `kill` has no memory preconditions, it takes two integers. The
    // only hazard is a pid with group semantics (0, -1, or negative), which
    // callers rule out by obtaining `pid` from `kill_target`, and which the
    // assertion above checks in debug builds.
    let ret = unsafe { libc::kill(pid, signal) };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn stop_session(id_or_name: Option<&str>, dirs: &Dirs) {
    let meta = session::find_session(id_or_name, dirs).unwrap_or_else(|| {
        if let Some(q) = id_or_name {
            eprintln!("session '{q}' not found");
        } else {
            eprintln!("no sessions found");
        }
        std::process::exit(1);
    });

    if !meta.is_alive() {
        eprintln!("session {} is not running", meta.id);
        std::process::exit(1);
    }

    let pid = meta.pid.unwrap_or_else(|| {
        eprintln!("session {} has no pid recorded", meta.id);
        std::process::exit(1);
    });

    let target = kill_target(pid).unwrap_or_else(|e| {
        eprintln!("session {}: {e}", meta.id);
        std::process::exit(1);
    });

    eprintln!("stopping session {} (pid {pid})...", meta.id);

    // Send SIGTERM for graceful shutdown
    if let Err(e) = send_signal(target, libc::SIGTERM) {
        eprintln!("failed to send SIGTERM: {e}");
        std::process::exit(1);
    }

    // Wait briefly for exit, then SIGKILL
    for _ in 0..30 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if !meta.is_alive() {
            eprintln!("session {} stopped", meta.id);
            return;
        }
    }

    eprintln!("session {} did not exit, sending SIGKILL", meta.id);
    match send_signal(target, libc::SIGKILL) {
        Ok(()) => eprintln!("session {} killed", meta.id),
        // The process exited between the SIGTERM wait and now.
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
            eprintln!("session {} exited", meta.id);
        }
        Err(e) => {
            eprintln!("failed to send SIGKILL: {e}");
            std::process::exit(1);
        }
    }
}

fn update_image(name: &str, dirs: &Dirs) {
    let path = match image::image_path(name, dirs) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    if !path.exists() {
        eprintln!("image '{name}' not found");
        std::process::exit(1);
    }

    let meta = redan::image_meta::ImageMeta::load(&path).unwrap_or_else(|| {
        eprintln!("image '{name}' has no build metadata (cannot determine how it was built)");
        eprintln!("  remove and rebuild manually: redan image remove {name}");
        std::process::exit(1);
    });

    eprintln!("updating image '{name}'...");

    if matches!(meta.source, redan::image_meta::ImageSource::Unknown) {
        eprintln!("image '{name}' was built from an unknown source, cannot update");
        eprintln!("  remove and rebuild manually: redan image remove {name}");
        std::process::exit(1);
    }

    // Move old image aside so we can restore it if the rebuild fails.
    // The build functions require the destination not to exist.
    let backup = {
        let mut b = path.clone();
        b.set_extension("bak");
        b
    };
    if let Err(e) = std::fs::rename(&path, &backup) {
        eprintln!("cannot back up old image: {e}");
        std::process::exit(1);
    }

    let result = match &meta.source {
        redan::image_meta::ImageSource::Dockerfile { path } => {
            image::import_dockerfile(name, path, dirs)
        }
        redan::image_meta::ImageSource::Docker { image: img } => {
            image::import_docker(name, img, dirs)
        }
        redan::image_meta::ImageSource::Devcontainer { path } => {
            let config_path = cmd::init::resolve_devcontainer_path(path);
            image::import_devcontainer(name, &config_path, dirs)
        }
        redan::image_meta::ImageSource::Create {
            packages,
            run_commands,
        } => image::create(name, packages, run_commands, dirs),
        redan::image_meta::ImageSource::Unknown => unreachable!(),
    };

    match result {
        Ok(_) => {
            let _ = std::fs::remove_dir_all(&backup);
            eprintln!("image '{name}' updated");
        }
        Err(e) => {
            eprintln!("update failed: {e}");
            // Restore the old image so the user isn't left with nothing
            if let Err(restore_err) = std::fs::rename(&backup, &path) {
                eprintln!("cannot restore old image: {restore_err}");
                eprintln!("  backup is at: {}", backup.display());
            } else {
                eprintln!("old image restored");
            }
            std::process::exit(1);
        }
    }
}

fn import_image(
    name: &str,
    from: Option<String>,
    dockerfile: Option<String>,
    devcontainer: Option<String>,
    force: bool,
    dirs: &Dirs,
) -> std::io::Result<()> {
    if force
        && let Ok(path) = image::image_path(name, dirs)
        && path.exists()
    {
        eprintln!("removing existing image '{name}'...");
        image::remove(name, dirs)?;
    }
    if let Some(docker_image) = from {
        image::import_docker(name, &docker_image, dirs)?;
        return Ok(());
    }
    if let Some(path) = dockerfile {
        image::import_dockerfile(name, &path, dirs)?;
        return Ok(());
    }
    if let Some(path) = devcontainer {
        let config_path = cmd::init::resolve_devcontainer_path(&path);
        image::import_devcontainer(name, &config_path, dirs)?;
        return Ok(());
    }
    eprintln!("specify --from <image>, --dockerfile <path>, or --devcontainer <path>");
    std::process::exit(1);
}

fn session_status_label(s: &session::SessionMeta) -> &'static str {
    match &s.status {
        session::SessionStatus::Running if s.is_alive() => "running",
        session::SessionStatus::Running => "exited",
        session::SessionStatus::Finished => "finished",
        session::SessionStatus::Failed => "failed",
    }
}

/// Build an agent image from a Dockerfile embedded in the binary.
fn build_bundled_image(name: &str, dirs: &Dirs) -> std::io::Result<std::path::PathBuf> {
    /// Each agent's Dockerfile with the npm manifest and lockfile it copies.
    const AGENT_IMAGES: &[(&str, [(&str, &str); 3])] = &[
        (
            "claude-code",
            [
                (
                    "Dockerfile",
                    include_str!("../dockerfiles/claude-code/Dockerfile"),
                ),
                (
                    "package.json",
                    include_str!("../dockerfiles/claude-code/package.json"),
                ),
                (
                    "package-lock.json",
                    include_str!("../dockerfiles/claude-code/package-lock.json"),
                ),
            ],
        ),
        (
            "pi",
            [
                ("Dockerfile", include_str!("../dockerfiles/pi/Dockerfile")),
                (
                    "package.json",
                    include_str!("../dockerfiles/pi/package.json"),
                ),
                (
                    "package-lock.json",
                    include_str!("../dockerfiles/pi/package-lock.json"),
                ),
            ],
        ),
        (
            "opencode",
            [
                (
                    "Dockerfile",
                    include_str!("../dockerfiles/opencode/Dockerfile"),
                ),
                (
                    "package.json",
                    include_str!("../dockerfiles/opencode/package.json"),
                ),
                (
                    "package-lock.json",
                    include_str!("../dockerfiles/opencode/package-lock.json"),
                ),
            ],
        ),
    ];

    let Some((_, files)) = AGENT_IMAGES.iter().find(|(image, _)| *image == name) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no bundled Dockerfile for image '{name}'"),
        ));
    };

    let tmp = std::env::temp_dir().join(format!("redan-{name}-build"));
    std::fs::create_dir_all(&tmp)?;
    for (file, content) in files {
        std::fs::write(tmp.join(file), content)?;
    }
    let df_path = tmp.join("Dockerfile");
    let result = image::import_dockerfile(name, df_path.to_str().unwrap_or(""), dirs);
    let _ = std::fs::remove_dir_all(&tmp);
    result
}

#[cfg(test)]
mod tests {
    use super::{kill_target, shell_quote};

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

    #[test]
    fn kill_target_rejects_pid_that_wraps_to_minus_one() {
        // kill(-1, sig) signals every process the user may signal.
        let err = kill_target(u32::MAX).unwrap_err();
        assert!(err.contains("invalid pid"), "{err}");
    }

    #[test]
    fn kill_target_rejects_pid_above_i32_max() {
        assert!(kill_target(u32::try_from(i32::MAX).unwrap() + 1).is_err());
    }

    #[test]
    fn kill_target_rejects_zero_pid() {
        // kill(0, sig) signals our own process group.
        assert!(kill_target(0).is_err());
    }

    #[test]
    fn kill_target_rejects_init_pid() {
        assert!(kill_target(1).is_err());
    }

    #[test]
    fn kill_target_accepts_ordinary_pid() {
        assert_eq!(kill_target(2), Ok(2));
        assert_eq!(kill_target(4242), Ok(4242));
        assert_eq!(kill_target(i32::MAX.cast_unsigned()), Ok(i32::MAX));
    }
}
