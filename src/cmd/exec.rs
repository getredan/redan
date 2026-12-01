use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use redan::ca::MitmCa;
use redan::filter::FilterConfig;
use redan::proxy;
use redan::secret::SecretBinding;
use redan::session;
use redan::templates;
use redan::vm;

use crate::cmd::filter::FilterProcess;

/// Where the host-side `redan` logs go while a session runs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogDestination {
    /// Leave logs on stderr.
    Stderr,
    /// Redirect logs to the session's `redan.log`, so they don't interleave
    /// with guest output on the terminal.
    SessionFile,
}

/// Everything a session needs, assembled once from config, agent profile and
/// flags before anything runs. A detached session gets it serialized.
#[derive(serde::Serialize, serde::Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches, one per CLI flag, that the session reads one at a time"
)]
pub(crate) struct LaunchRequest {
    /// The agent profile the session runs, like `claude`, if any.
    pub agent: Option<String>,
    pub rootfs: String,
    pub command: String,
    pub interactive: bool,
    pub timeout_secs: u64,
    pub secret_specs: Vec<String>,
    pub allow_host_specs: Vec<String>,
    /// The allowlist entries you or an agent profile named, on the command
    /// line, in your own config or in the profile. Only these may reach a
    /// private address, the rest came from the project.
    #[serde(default)]
    pub named_hosts: Vec<String>,
    pub forward_specs: Vec<String>,
    pub mount_specs: Vec<String>,
    pub audit_log_path: Option<String>,
    pub image_name: Option<String>,
    pub guest_env: BTreeMap<String, String>,
    pub discover: bool,
    pub session_name: Option<String>,
    /// Run the user command as this OS user (via `runuser`).
    pub run_as: Option<String>,
    /// Host files to copy into the guest before the user command runs, as
    /// `(host_path, guest_dir, filename)`, owned by `run_as` when it's set.
    /// Used for credentials the agent reads from a file.
    pub stage_files: Vec<(PathBuf, String, String)>,
    /// `[files] hide`: paths in the project the guest can't see.
    pub hide: Vec<String>,
    /// `[files] read_only`: paths the guest can't change, on top of
    /// `filter::builtin_read_only`.
    pub read_only: Vec<String>,
    /// Launch headless Chrome with CDP and an allowlist proxy.
    pub browser: bool,
    /// Relay SSH to allowed hosts.
    pub ssh: bool,
    /// Refuse git pushes over HTTPS to every host.
    pub deny_git_push: bool,
    /// An admin policy's ceiling: allowlist entries outside it are dropped,
    /// whatever added them.
    pub host_ceiling: Option<redan::policy::NetworkPolicy>,
}

/// Run a sandboxed VM session for `cfg` to completion. A detached session's
/// daemon passes the session it was given as `existing_session`, and logs go to
/// `log_destination`. Returns the guest exit code, which the caller should
/// propagate.
#[expect(
    clippy::too_many_lines,
    reason = "one session lifecycle (setup, boot, wait, teardown) sharing session, proxy and VM state"
)]
pub(crate) fn run(
    cfg: &LaunchRequest,
    existing_session: Option<&str>,
    log_destination: LogDestination,
) -> i32 {
    // Create or reuse session
    let session_id = existing_session.map_or_else(session::new_id, Into::into);
    if existing_session.is_some() && !session::valid_session_id(&session_id) {
        eprintln!("invalid session ID: {session_id}");
        std::process::exit(1);
    }
    let mut meta = if existing_session.is_some() {
        // Daemon mode: reload existing metadata (written by exec_detached)
        let meta_path = session::session_dir(&session_id).join("meta.json");
        let json = std::fs::read_to_string(&meta_path).unwrap_or_else(|e| {
            eprintln!("cannot read session metadata {}: {e}", meta_path.display());
            std::process::exit(1);
        });
        serde_json::from_str(&json).unwrap_or_else(|e| {
            eprintln!("invalid session metadata {}: {e}", meta_path.display());
            std::process::exit(1);
        })
    } else {
        let mut m =
            session::SessionMeta::new(&session_id, cfg.image_name.as_deref(), Some(&cfg.command));
        m.name.clone_from(&cfg.session_name);
        if let Some(p) = &cfg.audit_log_path {
            m.set_audit_log(p);
        }
        if let Err(e) = m.save() {
            log::warn!("cannot save session metadata: {e}");
        }
        m
    };
    log::info!("session {session_id} started");

    // Redirect logs to a file so they don't interleave with guest output.
    if log_destination == LogDestination::SessionFile {
        let log_path = session::session_dir(&session_id).join("redan.log");
        eprintln!("session: {session_id} (logs: {})", log_path.display());
        crate::redirect_logs_to_file(&log_path);
    }

    // Use session audit log if no explicit --audit-log
    let session_audit = session::audit_log_path(&session_id);
    let audit_log_path = cfg
        .audit_log_path
        .clone()
        .unwrap_or_else(|| session_audit.to_string_lossy().into_owned());
    let audit_log_path = Some(audit_log_path.as_str());

    let ca = MitmCa::generate().unwrap_or_else(|e| {
        eprintln!("failed to generate MITM CA: {e}");
        std::process::exit(1);
    });
    log::info!("MITM CA generated");

    // Parse secrets: generate placeholders, collect bindings
    let mut secrets: Vec<SecretBinding> = Vec::new();
    let mut secret_env: Vec<(String, String)> = Vec::new();
    for spec in &cfg.secret_specs {
        match parse_secret(spec) {
            Ok((env_name, binding)) => {
                log::info!(
                    "secret: {env_name} -> placeholder {} for [{}]",
                    binding.placeholder(),
                    binding.allowed_hosts().join(", ")
                );
                secret_env.push((env_name, binding.placeholder().to_string()));
                secrets.push(binding);
            }
            Err(e) => {
                let redacted = redact_secret_spec(spec);
                eprintln!("invalid --secret spec '{redacted}': {e}");
                std::process::exit(1);
            }
        }
    }

    // Default-deny: all outbound HTTPS blocked unless explicitly allowed.
    let allowed_hosts: Option<Vec<String>> = if cfg
        .allow_host_specs
        .iter()
        .any(|spec| spec == redan::host::ALL)
    {
        None
    } else {
        let mut hosts: Vec<String> = cfg
            .allow_host_specs
            .iter()
            .map(|host| host.to_ascii_lowercase())
            .collect();
        // Include secret hosts automatically
        for s in &secrets {
            for h in s.allowed_hosts() {
                let lower = h.to_ascii_lowercase();
                if !hosts.contains(&lower) {
                    hosts.push(lower);
                }
            }
        }
        if let Some(ceiling) = &cfg.host_ceiling {
            hosts.retain(|host| {
                let covered = ceiling.covers(host);
                if !covered {
                    eprintln!("warning: not allowing {host}: the admin policy's [network] allow doesn't cover it");
                }
                covered
            });
        }
        if hosts.is_empty() {
            log::info!("network: default-deny (no hosts allowed)");
        } else {
            log::info!("allowed hosts: {}", hosts.join(", "));
        }
        Some(hosts)
    };

    // Parse mounts. Each one goes through a project filter of its own, and
    // libkrun shares the filter's mount instead of the directory.
    let mut filters: Vec<FilterProcess> = Vec::new();
    let mut virtiofs_mounts: Vec<(String, String, bool)> = Vec::new();
    let mut guest_mounts: Vec<(String, String, bool)> = Vec::new();
    // The mount of the host's current directory becomes the guest working
    // directory, so the agent starts in the project (sees its git repo,
    // relative paths) instead of in `/`.
    let cwd = std::env::current_dir().and_then(std::fs::canonicalize).ok();
    let mut workdir: Option<(usize, String)> = None;
    for (i, spec) in cfg.mount_specs.iter().enumerate() {
        let (host_path, guest_path, read_only) = parse_mount(spec);
        if let Err(msg) = validate_guest_path(&guest_path) {
            eprintln!("invalid mount '{spec}': {msg}");
            std::process::exit(1);
        }
        if !Path::new(&host_path).exists() {
            eprintln!("mount source does not exist: {host_path}");
            std::process::exit(1);
        }
        if std::fs::canonicalize(&host_path).is_ok_and(|p| in_git_dir(&p)) {
            eprintln!(
                "mount source is inside a .git directory, whose config and hooks host git \
                 runs: {host_path}"
            );
            std::process::exit(1);
        }
        // The guest starts where you are: in the mount that contains your
        // directory, the closest one if several do.
        if let Some(cwd) = &cwd
            && let Ok(source) = std::fs::canonicalize(&host_path)
            && let Ok(below) = cwd.strip_prefix(&source)
            && workdir
                .as_ref()
                .is_none_or(|(depth, _)| source.components().count() > *depth)
        {
            let dir = Path::new(&guest_path).join(below);
            workdir = Some((
                source.components().count(),
                dir.to_string_lossy().into_owned(),
            ));
        }
        let tag = format!("fs{i}");
        let ro_label = if read_only { " (ro)" } else { "" };
        log::info!("mount: {host_path} -> {guest_path}{ro_label} (tag={tag})");
        let filter = start_filter(&session_id, &tag, &host_path, cfg, audit_log_path);
        virtiofs_mounts.push((
            tag.clone(),
            filter.mountpoint().to_string_lossy().into_owned(),
            read_only,
        ));
        filters.push(filter);
        guest_mounts.push((tag, guest_path, read_only));
    }
    if !filters.is_empty() && !cfg.hide.is_empty() {
        // A test that imports a hidden module fails in the guest with an
        // error that doesn't mention redan, so say what's hidden up front.
        eprintln!("hiding from the guest: {}", cfg.hide.join(", "));
    }

    // Validate run_as username before interpolating into shell commands
    if let Some(user) = cfg.run_as.as_deref()
        && let Err(msg) = validate_username(user)
    {
        eprintln!("invalid --run-as username: {msg}");
        std::process::exit(1);
    }

    // The session script runs in the guest's overlay root, after the boot
    // script mounted the shares: network setup, the session's files from the
    // share, the user and the user command.
    let mut session_script = vec![
        vm::net_setup_commands(&proxy::GATEWAY_IP.to_string(), proxy::GUEST_IP),
        format!(
            "mkdir -p /etc/redan && cp {share}/policy /etc/redan/policy",
            share = vm::SESSION_SHARE
        ),
        vm::ca_install_commands(&format!("{}/ca.pem", vm::SESSION_SHARE)),
    ];
    if let Some(user) = cfg.run_as.as_deref() {
        session_script.push(ensure_user_command(user));
    }
    for (i, (_, guest_dir, filename)) in cfg.stage_files.iter().enumerate() {
        session_script.push(stage_file_command(
            i,
            guest_dir,
            filename,
            cfg.run_as.as_deref(),
        ));
    }
    // `cd` runs after the boot script mounted the shares, so the cwd resolves
    // to the mounted directory (not the empty pre-mount inode); `runuser`
    // then inherits it.
    session_script.push(with_workdir(
        wrap_run_as(&cfg.command, cfg.run_as.as_deref()),
        workdir.as_ref().map(|(_, dir)| dir.as_str()),
    ));

    let mut env: Vec<String> = vec![
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        "TERM=xterm".into(),
        "SSL_CERT_FILE=/etc/ssl/certs/redan-ca.pem".into(),
        "NODE_EXTRA_CA_CERTS=/etc/ssl/certs/redan-ca.pem".into(),
        "REDAN=1".into(),
    ];

    // Tell the guest about network policy
    match &allowed_hosts {
        None => {
            env.push("REDAN_NETWORK=allow-all".into());
        }
        Some(hosts) if hosts.is_empty() => {
            env.push("REDAN_NETWORK=deny-all".into());
            env.push("REDAN_ALLOWED_HOSTS=".into());
        }
        Some(hosts) => {
            env.push("REDAN_NETWORK=restrict".into());
            env.push(format!("REDAN_ALLOWED_HOSTS={}", hosts.join(",")));
        }
    }

    // The agent user's home lasts per project and image, see
    // `session::agent_home_dir`.
    let home = cfg.run_as.as_deref().map(|user| {
        let project = cwd.as_deref().unwrap_or_else(|| Path::new("/"));
        // Another spelling of the same rootfs gets the same home.
        let rootfs =
            std::fs::canonicalize(&cfg.rootfs).unwrap_or_else(|_| cfg.rootfs.clone().into());
        (
            format!("/home/{user}"),
            session::agent_home_dir(&rootfs, project),
        )
    });
    if let Some((_, host_home)) = &home {
        use std::os::unix::fs::DirBuilderExt as _;

        if let Err(e) = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(host_home)
        {
            eprintln!("error: cannot create {}: {e}", host_home.display());
            std::process::exit(1);
        }
        virtiofs_mounts.push((
            vm::HOME_SHARE_TAG.into(),
            host_home.to_string_lossy().into_owned(),
            false,
        ));
    }

    // Everything the guest gets from this session goes through a share of
    // its own, so nothing is written into the image.
    let share = session::session_dir(&session_id).join("guest");
    let share_files = SessionShare {
        ca_pem: ca.ca_cert_pem(),
        policy: &templates::guest_policy(allowed_hosts.as_ref()),
        stage_files: &cfg.stage_files,
        boot_script: &vm::overlay_boot_script(
            &guest_mounts,
            home.as_ref().map(|(guest_home, _)| guest_home.as_str()),
        ),
        session_script: &session_script.join("\n"),
    };
    if let Err(e) = share_files.write(&share) {
        eprintln!("error: cannot prepare {}: {e}", share.display());
        std::process::exit(1);
    }
    virtiofs_mounts.push((
        vm::SESSION_SHARE_TAG.into(),
        share.to_string_lossy().into_owned(),
        true,
    ));

    // Add secret placeholders as env vars
    for (name, placeholder) in &secret_env {
        env.push(format!("{name}={placeholder}"));
    }

    // Add user-defined env vars from config
    for (name, value) in &cfg.guest_env {
        env.push(format!("{name}={value}"));
    }

    if cfg.browser {
        env.push("REDAN_BROWSER=1".into());
        env.push(format!("REDAN_BROWSER_HOST={}", proxy::GATEWAY_IP));
        env.push(format!(
            "REDAN_BROWSER_CDP_PORT={}",
            redan::browser::CDP_PORT
        ));
    }

    let vm_config = vm::VmConfig {
        rootfs: cfg.rootfs.clone(),
        vcpus: 4,
        ram_mib: 4096,
        command: vm::bootstrap_command(),
        env,
        virtiofs_mounts,
        interactive: cfg.interactive,
        read_only_root: true,
    };

    let upstream = upstream();

    // libkrun handles raw terminal mode inside krun_start_enter via its
    // implicit console setup (setup_terminal_raw_mode). Calling cfmakeraw
    // here before libkrun breaks console output due to interaction between
    // the pre-existing raw mode and libkrun's make_non_blocking on dup'd fds.
    // Save the state so the parent can restore it after reaping the VM
    // child; libkrun raw-modes the TTY whenever stdin is one, not just
    // in interactive mode.
    redan::terminal::save_terminal();

    let vm_handle = vm::Vm::boot(&vm_config).unwrap_or_else(|e| {
        eprintln!("failed to boot VM: {e}");
        std::process::exit(1);
    });

    // Ignore SIGINT in the parent. Ctrl-C must reach the guest, not kill
    // redan: the terminal delivers SIGINT to the whole foreground process
    // group, and the VM child (libkrun) forwards it to the guest console.
    // The guest agent handles it (or its shell exits), the VM child dies,
    // and the parent cleans up through the normal reap path.
    // SAFETY: `signal(signum, handler)` needs a valid signal number and a
    // valid handler value. SIGINT is a valid, catchable signal, and SIG_IGN
    // is a disposition constant rather than a function pointer, so no handler
    // code can run and no handler state can be invalidated.
    let previous = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
    if previous == libc::SIG_ERR {
        // Not fatal: the VM child is already running, so exiting here would
        // orphan it. Ctrl-C would then also terminate redan itself.
        eprintln!(
            "warning: could not ignore SIGINT: {}",
            std::io::Error::last_os_error()
        );
    }

    let net_sock = match vm_handle.net_sock.try_clone() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to clone VM network socket: {e}");
            std::process::exit(1);
        }
    };

    let mut forwards: Vec<proxy::ForwardSpec> = Vec::new();
    for spec in &cfg.forward_specs {
        match proxy::parse_forward_spec(spec) {
            Ok(fwd) => {
                if forwards.iter().any(|f| f.guest_port == fwd.guest_port) {
                    eprintln!("duplicate forward guest port: {}", fwd.guest_port);
                    std::process::exit(1);
                }
                log::info!(
                    "forward: :{} -> 127.0.0.1:{}",
                    fwd.guest_port,
                    fwd.host_port
                );
                forwards.push(fwd);
            }
            Err(e) => {
                eprintln!("invalid --forward spec '{spec}': {e}");
                std::process::exit(1);
            }
        }
    }

    // Launch headless Chrome if requested. Held until proxy::run returns.
    let _browser = if cfg.browser {
        match redan::browser::Browser::launch(redan::browser::BrowserConfig {
            allowed_hosts: allowed_hosts.clone(),
        }) {
            Ok(b) => {
                // Chrome shares the agent's allowlist. Make the scope explicit
                // so an agent that can't reach a site reads it as policy, not breakage.
                match &allowed_hosts {
                    Some(h) if h.is_empty() => log::info!(
                        "browser: Chrome egress blocked (default-deny); pass --allow-host to let Chrome reach sites"
                    ),
                    Some(h) => log::info!("browser: Chrome egress limited to {}", h.join(", ")),
                    None => log::info!("browser: Chrome egress unrestricted (--allow-host '*')"),
                }

                // Add CDP forward so the guest can reach Chrome
                let cdp_fwd = proxy::ForwardSpec {
                    guest_port: redan::browser::CDP_PORT,
                    host_port: redan::browser::CDP_PORT,
                };
                match forwards.iter().find(|f| f.guest_port == cdp_fwd.guest_port) {
                    Some(existing) if existing.host_port != cdp_fwd.host_port => {
                        eprintln!(
                            "error: --browser reserves guest port {} for Chrome CDP, \
                             but it is already forwarded to host port {}",
                            cdp_fwd.guest_port, existing.host_port
                        );
                        std::process::exit(1);
                    }
                    Some(_) => {}
                    None => {
                        log::info!(
                            "forward: :{} -> 127.0.0.1:{} (CDP)",
                            cdp_fwd.guest_port,
                            cdp_fwd.host_port
                        );
                        forwards.push(cdp_fwd);
                    }
                }
                Some(b)
            }
            Err(e) => {
                eprintln!("error: failed to launch browser: {e}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let discovered = proxy::run(proxy::ProxyConfig {
        host_sock: net_sock,
        ca: std::sync::Arc::new(std::sync::Mutex::new(ca)),
        secrets: &secrets,
        timeout: Duration::from_secs(cfg.timeout_secs),
        allowlist: redan::host::Allowlist::new(allowed_hosts, &cfg.named_hosts),
        audit_log_path,
        discover: cfg.discover,
        forwards: &forwards,
        upstream,
        ssh: cfg.ssh,
        deny_git_push: cfg.deny_git_push,
    });

    // Reap the VM child (kills it first if the proxy hit its timeout
    // while the guest was still running) and restore the terminal.
    // libkrun restores it on clean guest shutdown, but not when killed.
    let guest_code = vm_handle.shutdown();
    redan::terminal::restore_saved_terminal();
    drop(filters);
    // The share holds copies of staged credentials.
    if let Err(e) = std::fs::remove_dir_all(&share) {
        log::warn!("cannot remove {}: {e}", share.display());
    }

    if cfg.discover && !discovered.is_empty() {
        eprintln!("\n--- discovered hosts ---");
        eprintln!("The agent connected to these hosts:\n");
        for host in &discovered {
            eprintln!("  {host}");
        }
        eprintln!("\nSuggested redan.toml:\n");
        eprintln!("[network]");
        eprintln!("allow = [");
        for host in &discovered {
            eprintln!("    \"{host}\",");
        }
        eprintln!("]");
    }

    meta.finish(guest_code == 0);
    log::info!("session {session_id} finished (guest exit code {guest_code})");
    guest_code
}

/// Redact a secret spec for error messages. Shows `ENV_VAR=<redacted>:hosts`.
/// Where the proxy connects upstream. `test-support` builds take fake
/// servers from the environment, so the end-to-end tests can reach them.
#[cfg(feature = "test-support")]
fn upstream() -> redan::tls::Upstream {
    match redan::tls::Upstream::from_test_env(|var| std::env::var(var).ok()) {
        Ok(upstream) => upstream.unwrap_or_default(),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(feature = "test-support"))]
fn upstream() -> redan::tls::Upstream {
    redan::tls::Upstream::default()
}

fn redact_secret_spec(spec: &str) -> String {
    let Some((name, rest)) = spec.split_once('=') else {
        return "<malformed>".into();
    };
    rest.rsplit_once(':').map_or_else(
        || format!("{name}=<redacted>"),
        |(_, hosts)| format!("{name}=<redacted>:{hosts}"),
    )
}

/// Parse secret spec: `ENV_VAR=real_value:host1,host2`
///
/// The last `:` separates value from hosts (values may contain colons).
pub(crate) fn parse_secret(spec: &str) -> Result<(String, SecretBinding), String> {
    let (name_value, hosts) = spec
        .rsplit_once(':')
        .ok_or("expected ENV_VAR=value:hosts")?;
    let (env_name, value_ref) = name_value.split_once('=').ok_or("expected ENV_VAR=value")?;

    if env_name.is_empty() || value_ref.is_empty() || hosts.is_empty() {
        return Err("empty env name, value, or hosts".into());
    }

    if env_name.len() > 256 {
        return Err("env name too long (max 256 bytes)".into());
    }

    let real_value = redan::provider::resolve_secret_value(value_ref)
        .map_err(|e| format!("failed to resolve secret: {e}"))?;

    let allowed_hosts = split_hosts(hosts);
    let binding =
        SecretBinding::new(env_name, real_value, allowed_hosts).map_err(|e| e.to_string())?;

    Ok((env_name.to_string(), binding))
}

/// The hosts a `--secret` spec binds its value to, empty for a spec without
/// any.
pub(crate) fn secret_spec_hosts(spec: &str) -> Vec<String> {
    spec.rsplit_once(':')
        .map(|(_, hosts)| split_hosts(hosts))
        .unwrap_or_default()
}

fn split_hosts(hosts: &str) -> Vec<String> {
    hosts
        .split(',')
        .map(|host| host.trim().to_string())
        .collect()
}

/// Read secret specs from a file. One spec per line, `#` comments, blank lines skipped.
pub(crate) fn read_secret_file(path: &str) -> Result<Vec<String>, String> {
    use std::io::Read as _;

    let mut file = std::fs::File::open(path).map_err(|e| format!("cannot open {path}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {path}: {e}"))?;

    if !meta.is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    if meta.len() > 1_048_576 {
        return Err(format!("{path}: too large (max 1MB)"));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            eprintln!(
                "warning: {path} is accessible by other users (mode {:o}). Consider chmod 600.",
                mode & 0o777
            );
        }
    }

    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| format!("cannot read {path}: {e}"))?;

    Ok(content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(String::from)
        .collect())
}

/// Merge `--secret` and `--secret-file` into a single list.
pub(crate) fn collect_secret_specs(
    cli_secrets: &[String],
    secret_file: Option<&str>,
) -> Vec<String> {
    let mut specs: Vec<String> = cli_secrets.to_vec();
    if let Some(path) = secret_file {
        match read_secret_file(path) {
            Ok(file_specs) => specs.extend(file_specs),
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }
    specs
}

/// Parse a mount spec: `host[:guest[:ro]]`.
/// Returns `(host_path, guest_path, read_only)`.
/// Whether `path` is a `.git` directory or inside one. The filter only
/// protects a `.git` it sees by name, so a mount of the directory itself
/// would hand the guest its `config` and `hooks`.
fn in_git_dir(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == ".git")
}

pub(crate) fn parse_mount(spec: &str) -> (String, String, bool) {
    let (base, read_only) = spec
        .strip_suffix(":ro")
        .map_or((spec, false), |s| (s, true));

    match base.split_once(':') {
        Some((host, guest)) if !guest.is_empty() => {
            (host.to_string(), guest.to_string(), read_only)
        }
        _ => (base.to_string(), "/workspace".to_string(), read_only),
    }
}

fn validate_username(user: &str) -> Result<(), String> {
    if user.is_empty() {
        return Err("username must not be empty".into());
    }
    if user.len() > 32 {
        return Err(format!("username too long ({} chars, max 32)", user.len()));
    }
    if !user
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(format!("username contains invalid characters: {user:?}"));
    }
    Ok(())
}

/// Validate a guest mount target before it is used.
///
/// The guest path is interpolated into the guest's root boot shell
/// (`mount -t virtiofs <tag> <guest_path>`, `cd <workdir>`) and joined onto
/// the host rootfs to create the mountpoint. Requiring an absolute path over a
/// shell-safe character set with no `..` segments keeps the value out of
/// shell-injection range and stops the mountpoint `create_dir_all` from
/// escaping the rootfs via `..`.
fn validate_guest_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("guest mount path must not be empty".into());
    }
    if !path.starts_with('/') {
        return Err(format!("guest mount path must be absolute: {path:?}"));
    }
    if path.len() > 256 {
        return Err(format!(
            "guest mount path too long ({} chars, max 256)",
            path.len()
        ));
    }
    if !path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        return Err(format!(
            "guest mount path has invalid characters: {path:?} (allowed: letters, digits, / . _ -)"
        ));
    }
    if path.split('/').any(|segment| segment == "..") {
        return Err(format!("guest mount path must not contain '..': {path:?}"));
    }
    Ok(())
}

/// Shell command that creates the target user if it doesn't exist.
/// Runs as root in the init script, before `runuser` drops privileges.
/// Tries useradd (shadow-utils), Debian adduser, then Alpine/BusyBox
/// adduser. Stderr suppressed so failed attempts don't spew into the
/// terminal.
fn ensure_user_command(user: &str) -> String {
    format!(
        "id -u {user} >/dev/null 2>&1 || \
         useradd -m -s /bin/sh {user} 2>/dev/null || \
         adduser --disabled-password --gecos '' {user} 2>/dev/null || \
         adduser -D -h /home/{user} {user} 2>/dev/null"
    )
}

/// Wrap a command with `runuser -u {user} -- {command}` when `run_as` is set.
/// Network, CA, and mount setup run as root; only the user command drops privileges.
/// Uses `--` to separate runuser flags from the command; no extra sh -c layer
/// so the guest TTY passes through for interactive agents.
fn wrap_run_as(command: &str, run_as: Option<&str>) -> String {
    let Some(user) = run_as else {
        return command.to_string();
    };
    format!("runuser -u {user} -- {command}")
}

/// Prepend `cd <workdir> &&` so the agent starts in the mounted project
/// directory. No-op when there's no working directory or it's root.
fn with_workdir(command: String, workdir: Option<&str>) -> String {
    match workdir {
        Some(dir) if dir != "/" => {
            format!("cd '{}' && {command}", dir.replace('\'', "'\\''"))
        }
        _ => command,
    }
}

/// Start the project filter for the mount `tag` of `host_path`, with the
/// built-in read-only list and the session's `[files]` rules. Exits the
/// process if it can't, since the session must not see the directory
/// unfiltered.
fn start_filter(
    session_id: &str,
    tag: &str,
    host_path: &str,
    cfg: &LaunchRequest,
    audit_log_path: Option<&str>,
) -> FilterProcess {
    let mountpoint = session::session_dir(session_id).join("fuse").join(tag);
    if let Err(e) = std::fs::create_dir_all(&mountpoint) {
        eprintln!("error: cannot create {}: {e}", mountpoint.display());
        std::process::exit(1);
    }
    let config = FilterConfig {
        source: host_path.into(),
        mountpoint,
        hide: cfg.hide.clone(),
        // `launch` refuses `!` in config patterns, since one would make a
        // built-in read-only path writable. Only the built-in list has them.
        read_only: redan::filter::builtin_read_only()
            .into_iter()
            .chain(redan::project::git_read_only(Path::new(host_path)))
            .chain(
                cfg.read_only
                    .iter()
                    .filter(|p| !p.starts_with('!'))
                    .cloned(),
            )
            .collect(),
        audit_log: audit_log_path.map(PathBuf::from),
    };
    FilterProcess::start(&config).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(1);
    })
}

/// What a session hands its guest through the per-session share (see
/// [`vm::SESSION_SHARE`]).
struct SessionShare<'a> {
    ca_pem: &'a str,
    /// The guest's `/etc/redan/policy`.
    policy: &'a str,
    stage_files: &'a [(PathBuf, String, String)],
    boot_script: &'a str,
    session_script: &'a str,
}

impl SessionShare<'_> {
    /// Write the share into `dir`, which must not exist yet. Only you can
    /// read it, since staged files are credentials.
    fn write(&self, dir: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::DirBuilderExt as _;

        let private_dir = |path: &Path| std::fs::DirBuilder::new().mode(0o700).create(path);
        private_dir(dir)?;
        std::fs::write(dir.join("ca.pem"), self.ca_pem)?;
        std::fs::write(dir.join("policy"), self.policy)?;
        std::fs::write(dir.join("boot.sh"), self.boot_script)?;
        std::fs::write(dir.join("session.sh"), self.session_script)?;
        if !self.stage_files.is_empty() {
            private_dir(&dir.join("staged"))?;
        }
        for (i, (host_path, _, _)) in self.stage_files.iter().enumerate() {
            std::fs::copy(host_path, dir.join("staged").join(i.to_string()))?;
        }
        Ok(())
    }
}

/// Shell command that copies staged file `i` from the share to
/// `guest_dir/filename`, readable only by its owner, which is `run_as` when
/// set. The overlay root takes `chown`, unlike a virtio-fs share.
fn stage_file_command(i: usize, guest_dir: &str, filename: &str, run_as: Option<&str>) -> String {
    let target = format!("{guest_dir}/{filename}");
    let copy = format!(
        "mkdir -p {guest_dir} && cp {}/staged/{i} {target} && chmod 600 {target}",
        vm::SESSION_SHARE
    );
    match run_as {
        Some(user) => format!("{copy} && chown -R {user} {guest_dir}"),
        None => copy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn share(stage_files: &[(PathBuf, String, String)]) -> SessionShare<'_> {
        SessionShare {
            ca_pem: "PEM",
            policy: "policy",
            stage_files,
            boot_script: "boot",
            session_script: "session",
        }
    }

    #[test]
    fn session_share_is_private_and_holds_the_staged_files() {
        use std::os::unix::fs::PermissionsExt as _;

        let host = tempfile::tempdir().unwrap();
        let credentials = host.path().join(".credentials.json");
        std::fs::write(&credentials, "token").unwrap();
        let staged = [(
            credentials,
            "/home/dev/.claude".into(),
            ".credentials.json".into(),
        )];
        let dir = host.path().join("guest");

        share(&staged).write(&dir).unwrap();

        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert_eq!(
            std::fs::read_to_string(dir.join("staged/0")).unwrap(),
            "token"
        );
        assert_eq!(std::fs::read_to_string(dir.join("ca.pem")).unwrap(), "PEM");
        assert_eq!(
            std::fs::read_to_string(dir.join("session.sh")).unwrap(),
            "session"
        );
    }

    /// A leftover share could hold files from another session, so the share
    /// is only ever written into a directory of its own.
    #[test]
    fn session_share_refuses_an_existing_directory() {
        let host = tempfile::tempdir().unwrap();

        let err = share(&[]).write(host.path()).unwrap_err();

        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn stage_file_command_hands_the_file_to_the_agent_user() {
        assert_eq!(
            stage_file_command(0, "/home/dev/.claude", ".credentials.json", Some("dev")),
            "mkdir -p /home/dev/.claude && cp /run/redan/session/staged/0 \
             /home/dev/.claude/.credentials.json && chmod 600 /home/dev/.claude/.credentials.json \
             && chown -R dev /home/dev/.claude"
        );
    }

    #[test]
    fn parse_secret_basic() {
        let (name, binding) = parse_secret("TOKEN=secret123:api.github.com").unwrap();
        assert_eq!(name, "TOKEN");
        assert_eq!(binding.real_value(), "secret123");
        assert_eq!(binding.allowed_hosts(), &["api.github.com"]);
        assert!(binding.placeholder().starts_with("redan_ph_token_"));
    }

    #[test]
    fn parse_secret_value_with_colons() {
        let (name, binding) =
            parse_secret("DB_URL=postgres://user:pass@host:5432:db.example.com").unwrap();
        assert_eq!(name, "DB_URL");
        assert_eq!(binding.real_value(), "postgres://user:pass@host:5432");
        assert_eq!(binding.allowed_hosts(), &["db.example.com"]);
    }

    #[test]
    fn parse_secret_multiple_hosts() {
        let (_, binding) = parse_secret("KEY=val:api.github.com, registry.npmjs.org").unwrap();
        assert_eq!(
            binding.allowed_hosts(),
            &["api.github.com", "registry.npmjs.org"]
        );
    }

    #[test]
    fn parse_secret_empty_name_fails() {
        assert!(parse_secret("=value:host.com").is_err());
    }

    #[test]
    fn parse_secret_empty_value_fails() {
        assert!(parse_secret("KEY=:host.com").is_err());
    }

    #[test]
    fn parse_secret_empty_hosts_fails() {
        assert!(parse_secret("KEY=value:").is_err());
    }

    #[test]
    fn parse_secret_no_colon_fails() {
        assert!(parse_secret("KEY=value").is_err());
    }

    #[test]
    fn parse_secret_crlf_in_value_rejected() {
        assert!(parse_secret("KEY=val\r\nue:host.com").is_err());
        assert!(parse_secret("KEY=val\nue:host.com").is_err());
        assert!(parse_secret("KEY=val\rue:host.com").is_err());
    }

    #[test]
    fn parse_secret_wildcard_host_rejected() {
        // Wildcard secret hosts never inject (injection is exact-match on SNI),
        // so the spec must be rejected rather than silently no-op.
        assert!(parse_secret("KEY=val:*.github.com").is_err());
    }

    #[test]
    fn in_git_dir_finds_git_anywhere_in_the_path() {
        assert!(in_git_dir(Path::new("/home/me/project/.git")));
        assert!(in_git_dir(Path::new("/home/me/project/.git/modules/lib")));
        assert!(!in_git_dir(Path::new("/home/me/project")));
        assert!(!in_git_dir(Path::new("/home/me/project/.github")));
    }

    #[test]
    fn parse_mount_with_guest_path() {
        let (host, guest, ro) = parse_mount("/home/chris/project:/workspace");
        assert_eq!(host, "/home/chris/project");
        assert_eq!(guest, "/workspace");
        assert!(!ro);
    }

    #[test]
    fn parse_mount_default_guest_path() {
        let (host, guest, ro) = parse_mount("/home/chris/project");
        assert_eq!(host, "/home/chris/project");
        assert_eq!(guest, "/workspace");
        assert!(!ro);
    }

    #[test]
    fn parse_mount_read_only() {
        let (host, guest, ro) = parse_mount("/home/chris/.claude:/claude-config:ro");
        assert_eq!(host, "/home/chris/.claude");
        assert_eq!(guest, "/claude-config");
        assert!(ro);
    }

    #[test]
    fn parse_mount_read_only_no_guest_path() {
        let (host, guest, ro) = parse_mount("/home/chris/.claude:ro");
        assert_eq!(host, "/home/chris/.claude");
        assert_eq!(guest, "/workspace");
        assert!(ro);
    }

    #[test]
    fn wrap_run_as_none_passthrough() {
        assert_eq!(wrap_run_as("echo hello", None), "echo hello");
    }

    #[test]
    fn wrap_run_as_wraps_with_runuser() {
        let result = wrap_run_as("claude --dangerously-skip-permissions", Some("dev"));
        assert_eq!(
            result,
            "runuser -u dev -- claude --dangerously-skip-permissions"
        );
    }

    #[test]
    fn wrap_run_as_preserves_command_verbatim() {
        let result = wrap_run_as("echo 'hello world'", Some("dev"));
        assert_eq!(result, "runuser -u dev -- echo 'hello world'");
    }

    #[test]
    fn with_workdir_prepends_cd() {
        assert_eq!(
            with_workdir("runuser -u dev -- claude".into(), Some("/workspace")),
            "cd '/workspace' && runuser -u dev -- claude"
        );
        assert_eq!(
            with_workdir("ls".into(), Some("/workspace/it's here")),
            "cd '/workspace/it'\\''s here' && ls"
        );
    }

    #[test]
    fn with_workdir_root_is_noop() {
        assert_eq!(with_workdir("claude".into(), Some("/")), "claude");
    }

    #[test]
    fn with_workdir_none_is_noop() {
        assert_eq!(with_workdir("claude".into(), None), "claude");
    }

    #[test]
    fn ensure_user_command_creates_user() {
        let cmd = ensure_user_command("dev");
        assert!(cmd.starts_with("id -u dev"));
        // useradd tried first, then Debian adduser, then Alpine adduser
        assert!(cmd.contains("useradd -m -s /bin/sh dev"));
        assert!(cmd.contains("adduser --disabled-password --gecos '' dev"));
        assert!(cmd.contains("adduser -D -h /home/dev dev"));
    }

    #[test]
    fn validate_username_accepts_valid() {
        assert!(validate_username("dev").is_ok());
        assert!(validate_username("claude-code").is_ok());
        assert!(validate_username("user_123").is_ok());
        assert!(validate_username("a").is_ok());
    }

    #[test]
    fn validate_username_rejects_empty() {
        assert!(validate_username("").is_err());
    }

    #[test]
    fn validate_username_rejects_shell_injection() {
        assert!(validate_username("dev; rm -rf /").is_err());
        assert!(validate_username("$(whoami)").is_err());
        assert!(validate_username("dev\nroot").is_err());
    }

    #[test]
    fn validate_username_rejects_too_long() {
        let long = "a".repeat(33);
        assert!(validate_username(&long).is_err());
    }

    #[test]
    fn validate_guest_path_accepts_normal_mountpoints() {
        assert!(validate_guest_path("/workspace").is_ok());
        assert!(validate_guest_path("/home/dev/.claude").is_ok());
        assert!(validate_guest_path("/a/b-c_d.e2").is_ok());
        assert!(validate_guest_path("/").is_ok());
    }

    #[test]
    fn validate_guest_path_rejects_empty_or_relative() {
        assert!(validate_guest_path("").is_err());
        assert!(validate_guest_path("workspace").is_err());
        assert!(validate_guest_path("./workspace").is_err());
    }

    #[test]
    fn validate_guest_path_rejects_shell_metacharacters() {
        // These flow into the guest's root boot shell; none may pass.
        assert!(validate_guest_path("/work space").is_err());
        assert!(validate_guest_path("/x; rm -rf /").is_err());
        assert!(validate_guest_path("/x$(whoami)").is_err());
        assert!(validate_guest_path("/x`id`").is_err());
        assert!(validate_guest_path("/a|b").is_err());
        assert!(validate_guest_path("/a\nb").is_err());
        assert!(validate_guest_path("/a&b").is_err());
    }

    #[test]
    fn validate_guest_path_rejects_parent_traversal() {
        // Prevents the mountpoint create_dir_all from escaping the rootfs.
        assert!(validate_guest_path("/..").is_err());
        assert!(validate_guest_path("/a/../etc").is_err());
        assert!(validate_guest_path("/../../etc/cron.d").is_err());
    }

    #[test]
    fn validate_guest_path_rejects_too_long() {
        let long = format!("/{}", "a".repeat(256));
        assert!(validate_guest_path(&long).is_err());
    }

    #[test]
    fn read_secret_file_parses_lines() {
        let dir = std::env::temp_dir().join("redan-test-secret-file");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secrets.conf");
        std::fs::write(
            &path,
            "# comment\nTOKEN=abc:api.github.com\n\n  KEY=xyz:host.com  \n# another comment\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let specs = read_secret_file(path.to_str().unwrap()).unwrap();
        assert_eq!(specs, vec!["TOKEN=abc:api.github.com", "KEY=xyz:host.com"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
