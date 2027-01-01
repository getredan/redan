use std::process::ExitCode;

use clap::Parser;
use redan::dirs::Dirs;

use crate::cmd::Failure;

mod cmd;
mod logging;

const fn redan_banner() -> &'static str {
    r"
 ____  _____ ____    _    _   _
|  _ \| ____|  _ \  / \  | \ | |
| |_) |  _| | | | |/ _ \ |  \| |
|  _ <| |___| |_| / ___ \| |\  |
|_| \_\_____|____/_/   \_\_| \_|

Secure AI agent sandbox with network-layer secret injection"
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

        /// End the session after this many seconds. There's no limit unless
        /// you set one here or in `redan.toml`, and 0 turns that one off.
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
        #[arg(long = "allow-host", value_name = "HOST", value_parser = redan::host::parse_entry)]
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

        /// Write proxy/VM logs to a file. Prompts and errors stay in your
        /// terminal. With --detach, the session still logs to its redan.log.
        #[arg(long, value_name = "PATH")]
        log_file: Option<std::path::PathBuf>,

        /// Discover mode: allow all connections, print observed hosts at exit.
        /// Run once to find out what hosts the agent needs, then lock down.
        #[arg(long)]
        discover: bool,

        /// Let the agent control headless Chrome on the host via CDP. Not isolated:
        /// Chrome runs as you, so the agent can read and write your files.
        ///
        /// The guest sees `REDAN_BROWSER=1`, `REDAN_BROWSER_HOST`, and
        /// `REDAN_BROWSER_CDP_PORT` env vars.
        #[arg(long)]
        browser: bool,

        /// Run session in the background. `redan logs -f` follows its network events.
        #[arg(long, short = 'd')]
        detach: bool,

        /// Name this session for easy reference (e.g., `redan logs my-agent`).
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
        #[arg(long = "allow-host", value_name = "HOST", value_parser = redan::host::parse_entry)]
        allow_hosts: Vec<String>,

        /// Let the agent control headless Chrome on the host via CDP. Not isolated:
        /// Chrome runs as you, so the agent can read and write your files.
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

        /// End the session after this many seconds. There's no limit unless
        /// you set one here or in `redan.toml`, and 0 turns that one off.
        #[arg(long)]
        timeout: Option<u64>,

        /// Discover mode: allow all connections, print observed hosts at exit.
        #[arg(long)]
        discover: bool,

        /// Run session in the background. `redan logs -f` follows its network events.
        #[arg(long, short = 'd')]
        detach: bool,

        /// Name this session for easy reference.
        #[arg(long)]
        name: Option<String>,

        /// Extra arguments appended to the agent command (after `--`).
        #[arg(last = true)]
        extra: Vec<String>,
    },

    /// Attach to a running session (doesn't work yet)
    #[command(hide = true)]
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
    FuseFilter {
        /// The session's process. The filter exits if that isn't its parent.
        session_pid: u32,
    },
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

fn main() -> ExitCode {
    redan::ensure_crypto_provider();
    match run(Cli::parse()) {
        Ok(code) => u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from),
        Err(failure) => {
            failure.print();
            ExitCode::FAILURE
        }
    }
}

/// Run the subcommand `cli` names. Returns its exit code, the guest's for a
/// session.
#[expect(
    clippy::too_many_lines,
    reason = "one match arm per subcommand that unpacks clap fields into a handler call"
)]
fn run(cli: Cli) -> Result<i32, Failure> {
    let log_file = match &cli {
        Cli::Exec { log_file, .. } => log_file.as_deref(),
        _ => None,
    };
    logging::init(log_file)?;
    // These two need neither redan's directories nor the policy. `redan
    // init` only writes into the current directory.
    match cli {
        Cli::FuseFilter { session_pid } => return Ok(cmd::filter::serve(session_pid)),
        Cli::Init { claude } => return cmd::init::run(claude).map(|()| 0),
        _ => {}
    }
    let dirs = Dirs::current().map_err(|e| Failure::from(format!("error: {e}")))?;
    // `redan doctor` reports a broken policy instead of stopping on it.
    let policy = match cli {
        Cli::Doctor { .. } | Cli::FuseFilter { .. } | Cli::Init { .. } => None,
        _ => cmd::policy::load()?,
    };

    match cli {
        Cli::Doctor {
            secrets,
            secret_file,
            image,
        } => {
            let all_secrets = cmd::exec::collect_secret_specs(&secrets, secret_file.as_deref())?;
            Ok(cmd::doctor::run(&all_secrets, image.as_deref(), &dirs))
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
            log_file,
            browser,
            discover,
            detach,
            name,
        } => cmd::launch::exec(
            cmd::launch::ExecArgs {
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
                log_file,
                forwards,
                discover,
                mode: cmd::launch::LaunchMode::from_detach_flag(detach),
                name,
                run_as: None,
                browser,
            },
            policy.as_ref(),
            &dirs,
        ),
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
        } => cmd::launch::run(
            cmd::launch::RunArgs {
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
        ),
        Cli::Attach { session } => cmd::session::attach(session.as_deref(), &dirs).map(|()| 0),
        Cli::Stop { session } => cmd::session::stop(session.as_deref(), &dirs).map(|()| 0),
        Cli::Daemon { session } => cmd::daemon::serve(&session, policy.as_ref(), &dirs),

        Cli::Image { action } => match action {
            ImageAction::Create {
                name,
                packages,
                run_commands,
            } => cmd::image::create(&name, &packages, &run_commands, &dirs),
            ImageAction::List => {
                cmd::image::list(&dirs);
                Ok(())
            }
            ImageAction::Update { name } => cmd::image::update(&name, &dirs),
            ImageAction::Remove { name } => cmd::image::remove(&name, &dirs),
            ImageAction::Import {
                name,
                from,
                dockerfile,
                devcontainer,
                force,
            } => cmd::image::import(&name, from, dockerfile, devcontainer, force, &dirs),
        }
        .map(|()| 0),
        Cli::Logs {
            session,
            follow,
            json,
        } => cmd::logs::run(session.as_deref(), follow, json, &dirs).map(|()| 0),
        Cli::Login { agent, env } => Ok(cmd::login::run(&agent, env.as_deref(), &dirs)),
        Cli::Trust { path } => cmd::trust::trust_cmd(path.as_deref(), &dirs).map(|()| 0),
        Cli::Untrust { path } => cmd::trust::untrust_cmd(path.as_deref(), &dirs).map(|()| 0),
        // Served above, before the directories they don't need.
        Cli::FuseFilter { .. } | Cli::Init { .. } => Ok(0),
        Cli::Sessions { action } => match action {
            None => {
                cmd::session::list(&dirs);
                Ok(())
            }
            Some(SessionAction::Show { id }) => cmd::session::show(&id, &dirs),
            Some(SessionAction::Remove { id }) => cmd::session::remove(id, &dirs),
        }
        .map(|()| 0),
    }
}
