use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use redan::ca::MitmCa;
use redan::dirs::Dirs;
use redan::filter::FilterConfig;
use redan::git::GitPaths;
use redan::proxy;
use redan::secret::SecretBinding;
use redan::session::{self, SessionMeta, SessionStatus};
use redan::spec::{ForwardSpec, MountSpec, SecretSpec};
use redan::templates;
use redan::vm;

use crate::cmd::filter::FilterProcess;
use crate::cmd::signals;
use crate::cmd::{self, Failure};

/// Where the host-side `redan` logs go while a session runs.
#[derive(PartialEq, Eq)]
pub(crate) enum LogDestination {
    /// Leave logs on stderr.
    Stderr,
    /// Redirect logs to the session's `redan.log`, so they don't interleave
    /// with guest output on the terminal.
    SessionFile,
    /// Send stderr to the file you passed with `--log-file`. redan's own log
    /// lines go there from the start, see `logging::init`.
    File(PathBuf),
}

/// Everything a session needs, assembled once from config, agent profile and
/// flags before anything runs. A detached session gets it serialized.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches, one per CLI flag, that the session reads one at a time"
)]
pub(crate) struct LaunchRequest {
    /// The agent profile the session runs, like `claude`, if any.
    pub agent: Option<String>,
    /// The directory `hide` and `read_only` start at, without links: where you
    /// started redan, or the whole checkout under an admin policy.
    pub project: PathBuf,
    pub rootfs: String,
    pub command: String,
    pub interactive: bool,
    /// When to end the session, 0 for never.
    pub timeout_secs: u64,
    pub secret_specs: Vec<String>,
    /// Every host the guest may reach, including the ones `secret_specs` are
    /// bound to.
    pub allow_host_specs: Vec<String>,
    /// The allowlist entries you or an agent profile named, on the command
    /// line, in your own config or in the profile. Only these may reach a
    /// private address, the rest came from the project.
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
    /// `[files] read_only`: paths the guest can't change, on top of redan's own
    /// rules.
    pub read_only: Vec<String>,
    /// Launch headless Chrome with CDP and an allowlist proxy.
    pub browser: bool,
    /// Relay SSH to allowed hosts.
    pub ssh: bool,
    /// Refuse git pushes over HTTPS to every host.
    pub deny_git_push: bool,
}

/// Run `cfg` as session `session_id` until its guest exits, with redan's logs
/// going to `log_destination`. Returns the guest exit code, which the caller
/// should propagate.
pub(crate) fn run(
    cfg: &LaunchRequest,
    session_id: &str,
    log_destination: LogDestination,
    dirs: &Dirs,
) -> Result<i32, Failure> {
    let mut meta = SessionMeta::new(session_id, cfg.image_name.as_deref(), &cfg.command)?;
    meta.name.clone_from(&cfg.session_name);
    if let Some(path) = &cfg.audit_log_path {
        meta.set_audit_log(path);
    }
    // From here on `redan sessions` lists the session, and `redan stop` ends
    // it. `cmd::daemon` waits for that, so don't go on if it fails.
    meta.save(dirs)?;
    log::info!("session {session_id} started");

    // Send stderr to a file so it doesn't interleave with guest output.
    // `redirected_stderr` is dropped when this function returns, so an error it
    // returns still shows in your terminal.
    let log_path = match log_destination {
        LogDestination::Stderr => None,
        LogDestination::SessionFile => Some(session::log_path(session_id, dirs)),
        LogDestination::File(path) => Some(path),
    };
    let redirected_stderr = if let Some(log_path) = log_path {
        eprintln!("session: {session_id} (logs: {})", log_path.display());
        let redirected = crate::logging::redirect_stderr(&log_path).map_err(|e| {
            Failure::from(format!("cannot write logs to {}: {e}", log_path.display()))
        })?;
        Some(redirected)
    } else {
        None
    };

    let ended = run_guest(cfg, session_id, dirs);

    // The rest is for your terminal, not for the log.
    drop(redirected_stderr);
    // The share holds copies of staged credentials, so it goes first, and even
    // if the guest never started.
    cmd::session::remove_guest_share_or_warn(session_id, dirs);
    let status = if signals::STOP_REQUESTED.load(Ordering::Relaxed) {
        SessionStatus::Stopped
    } else if ended.as_ref().is_ok_and(|guest| guest.exit_code == 0) {
        SessionStatus::Finished
    } else {
        SessionStatus::Failed
    };
    if let Err(e) = meta.finish(status, dirs) {
        eprintln!("warning: cannot save the session's status: {e}");
    }
    let guest = ended?;
    if guest.timed_out {
        eprintln!(
            "redan ended the session after its time limit of {} seconds. \
             `--timeout 0` turns the limit off.",
            cfg.timeout_secs
        );
    }
    if cfg.discover && !guest.discovered.is_empty() {
        eprint!("{}", discover_report(&guest.discovered));
    }
    Ok(guest.exit_code)
}

/// How a session's guest ended.
struct GuestResult {
    exit_code: i32,
    /// Whether it reached the session's time limit.
    timed_out: bool,
    /// The hosts it reached, for `--discover`.
    discovered: Vec<String>,
}

/// Prepare the guest of session `session_id`, boot it, and serve its network
/// until it exits, times out or something asks the session to stop.
#[expect(
    clippy::too_many_lines,
    reason = "one guest lifecycle (setup, boot, wait) sharing secrets, proxy and VM state"
)]
fn run_guest(cfg: &LaunchRequest, session_id: &str, dirs: &Dirs) -> Result<GuestResult, Failure> {
    let audit_file = open_audit_log(cfg, session_id, dirs)?;
    // The filters are processes of their own and open the same file through this
    // path, even if the guest of another session puts a link in its place.
    let audit_log_path = PathBuf::from(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        audit_file.as_raw_fd()
    ));
    let audit_log = redan::audit::open(&audit_log_path)
        .map_err(|e| Failure::from(format!("cannot open the audit log: {e}")))?;

    let ca = MitmCa::generate()
        .map_err(|e| Failure::from(format!("failed to generate MITM CA: {e}")))?;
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
            Err(e) => return Err(invalid_secret(spec, &e)),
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
        let hosts: Vec<String> = cfg
            .allow_host_specs
            .iter()
            .map(|host| host.to_ascii_lowercase())
            .collect();
        if hosts.is_empty() {
            log::info!("network: default-deny (no hosts allowed)");
        } else {
            log::info!("allowed hosts: {}", hosts.join(", "));
        }
        Some(hosts)
    };

    // Your project gets mounted next, so from here on `redan stop`, a closed
    // terminal and Ctrl-C end the session through the cleanup in `run`. Before
    // this line they end redan right away, which matters while it waits for
    // Vault.
    signals::catch_stop_signals()
        .map_err(|e| Failure::from(format!("cannot catch signals: {e}")))?;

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
    let mounts = mounts(cfg)?;
    let git_paths = git_paths(&cfg.project, &mounts)?;
    for (i, Mount { spec, source }) in mounts.into_iter().enumerate() {
        let MountSpec {
            host: host_path,
            guest: guest_path,
            read_only,
        } = spec;
        // The guest starts where you are: in the mount that contains your
        // directory, the closest one if several do.
        if let Some(cwd) = &cwd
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
        let filter = start_filter(
            session_id,
            &tag,
            &source,
            cfg,
            &git_paths,
            &audit_log_path,
            dirs,
        )?;
        virtiofs_mounts.push((
            tag.clone(),
            filter.mountpoint().to_string_lossy().into_owned(),
            read_only,
        ));
        filters.push(filter);
        guest_mounts.push((tag, guest_path, read_only));
    }

    // Validate run_as username before interpolating into shell commands
    if let Some(user) = cfg.run_as.as_deref()
        && let Err(msg) = validate_username(user)
    {
        return Err(Failure::from(format!("invalid --run-as username: {msg}")));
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
        format!("cat {}/gitconfig >> /etc/gitconfig", vm::SESSION_SHARE),
        // The share is private to your user ID, which the agent's user may not
        // have, so it gets a copy.
        format!(
            "cp {share}/command.sh {GUEST_COMMAND} && chmod 644 {GUEST_COMMAND}",
            share = vm::SESSION_SHARE
        ),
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
    //
    // `exec` replaces the shell that runs this script. If it waited for the
    // command, Ctrl-C would end it with status 130, even when the command has a
    // `trap` for Ctrl-C and exits with a status of its own.
    let run_command = wrap_run_as(&format!("/bin/sh {GUEST_COMMAND}"), cfg.run_as.as_deref());
    session_script.push(with_workdir(
        format!("exec {run_command}"),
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
            session::agent_home_dir(&rootfs, project, !cfg.stage_files.is_empty(), dirs),
        )
    });
    if let Some((_, host_home)) = &home {
        use std::os::unix::fs::DirBuilderExt as _;

        if let Err(e) = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(host_home)
        {
            return Err(Failure::from(format!(
                "error: cannot create {}: {e}",
                host_home.display()
            )));
        }
        virtiofs_mounts.push((
            vm::HOME_SHARE_TAG.into(),
            host_home.to_string_lossy().into_owned(),
            false,
        ));
    }

    // Everything the guest gets from this session goes through a share of
    // its own, so nothing is written into the image.
    let share = session::guest_share_dir(session_id, dirs);
    let share_files = SessionShare {
        ca_pem: ca.ca_cert_pem(),
        policy: &templates::guest_policy(allowed_hosts.as_ref()),
        stage_files: &cfg.stage_files,
        boot_script: &vm::overlay_boot_script(
            &guest_mounts,
            home.as_ref().map(|(guest_home, _)| guest_home.as_str()),
        ),
        session_script: &session_script.join("\n"),
        command: &cfg.command,
    };
    if let Err(e) = share_files.write(&share) {
        return Err(Failure::from(format!(
            "error: cannot prepare {}: {e}",
            share.display()
        )));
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

    let upstream = upstream()?;

    // Ctrl-C and a closed terminal can come while redan gets the mounts ready.
    if signals::STOP_REQUESTED.load(Ordering::Relaxed) {
        return Err(Failure::from("stopped before the guest started"));
    }

    // libkrun handles raw terminal mode inside krun_start_enter via its
    // implicit console setup (setup_terminal_raw_mode). Calling cfmakeraw
    // here before libkrun breaks console output due to interaction between
    // the pre-existing raw mode and libkrun's make_non_blocking on dup'd fds.
    // Save the state so the parent can restore it after reaping the VM
    // child; libkrun raw-modes the TTY whenever stdin, stdout or stderr is
    // one, not just in interactive mode.
    redan::terminal::save_terminal();

    let vm_handle = vm::Vm::boot(&vm_config, &signals::STOP_REQUESTED)
        .map_err(|e| Failure::from(format!("failed to boot VM: {e}")))?;

    if let Err(e) = signals::leave_ctrl_c_to_the_guest() {
        // Not fatal, Ctrl-C would then stop the whole session.
        eprintln!("warning: could not ignore SIGINT: {e}");
    }

    let net_sock = match vm_handle.net_sock.try_clone() {
        Ok(s) => s,
        Err(e) => {
            return Err(Failure::from(format!(
                "failed to clone VM network socket: {e}"
            )));
        }
    };

    let mut forwards = parse_forwards(&cfg.forward_specs)?;
    for fwd in &forwards {
        log::info!(
            "forward: :{} -> 127.0.0.1:{}",
            fwd.guest_port,
            fwd.host_port
        );
    }

    // Launch headless Chrome if requested.
    let browser = if cfg.browser {
        match redan::browser::Browser::launch(redan::browser::BrowserConfig {
            allowed_hosts: allowed_hosts.clone(),
        }) {
            Ok(b) => {
                // Chrome's proxy uses the agent's allowlist. Log what it allows,
                // so you can tell a blocked page from a broken one.
                match &allowed_hosts {
                    Some(h) if h.is_empty() => log::info!(
                        "browser: Chrome's proxy allows no hosts, pass --allow-host to let pages load"
                    ),
                    Some(h) => log::info!("browser: Chrome's proxy allows {}", h.join(", ")),
                    None => log::info!("browser: Chrome's proxy allows every public host"),
                }

                // Add CDP forward so the guest can reach Chrome
                let cdp_fwd = ForwardSpec {
                    guest_port: redan::browser::CDP_PORT,
                    host_port: redan::browser::CDP_PORT,
                };
                match forwards.iter().find(|f| f.guest_port == cdp_fwd.guest_port) {
                    Some(existing) if existing.host_port != cdp_fwd.host_port => {
                        return Err(Failure::from(format!(
                            "error: --browser reserves guest port {} for Chrome CDP, \
                             but it is already forwarded to host port {}",
                            cdp_fwd.guest_port, existing.host_port
                        )));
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
                return Err(Failure::from(format!(
                    "error: failed to launch browser: {e}"
                )));
            }
        }
    } else {
        None
    };

    let ended = proxy::run(proxy::ProxyConfig {
        host_sock: net_sock,
        ca: std::sync::Arc::new(std::sync::Mutex::new(ca)),
        secrets: &secrets,
        timeout: Duration::from_secs(cfg.timeout_secs),
        stop: &signals::STOP_REQUESTED,
        allowlist: redan::host::Allowlist::new(allowed_hosts, &cfg.named_hosts),
        audit_log: Some(audit_log),
        discover: cfg.discover,
        forwards: &forwards,
        upstream,
        ssh: cfg.ssh,
        deny_git_push: cfg.deny_git_push,
    });

    // Reap the VM child (kills it first if the guest was still running when
    // the proxy hit its timeout or was asked to stop) and restore the terminal.
    // libkrun restores it on clean guest shutdown, but not when killed.
    let exit_code = vm_handle.shutdown();
    redan::terminal::restore_saved_terminal();
    // The guest is gone, and nothing else uses these.
    drop(filters);
    drop(browser);
    log::info!("session {session_id} finished (guest exit code {exit_code})");
    Ok(GuestResult {
        exit_code,
        timed_out: ended.timed_out,
        discovered: ended.discovered,
    })
}

/// What `--discover` reports at the end: the hosts the guest reached, and a
/// `[network]` block that allows them.
fn discover_report(hosts: &[String]) -> String {
    let listed: Vec<String> = hosts.iter().map(|host| format!("  {host}")).collect();
    let allowed: Vec<String> = hosts
        .iter()
        .map(|host| format!("    \"{host}\","))
        .collect();
    format!(
        "\n--- discovered hosts ---\nThe agent connected to these hosts:\n\n{}\n\n\
         Suggested redan.toml:\n\n[network]\nallow = [\n{}\n]\n",
        listed.join("\n"),
        allowed.join("\n")
    )
}
/// Where the proxy connects upstream. `test-support` builds take fake
/// servers from the environment, so the end-to-end tests can reach them.
#[cfg(feature = "test-support")]
fn upstream() -> Result<redan::tls::Upstream, Failure> {
    let upstream = redan::tls::Upstream::from_test_env(|var| std::env::var(var).ok())
        .map_err(|e| Failure::from(format!("error: {e}")))?;
    Ok(upstream.unwrap_or_default())
}

#[cfg(not(feature = "test-support"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the test-support build, which can fail"
)]
fn upstream() -> Result<redan::tls::Upstream, Failure> {
    Ok(redan::tls::Upstream::default())
}

/// Refuse a secret, mount or forward spec the session would refuse, before
/// the session starts, so a detached run fails in your terminal and not in
/// its log. A secret's value is only resolved in the session.
pub(crate) fn check_specs(
    secrets: &[String],
    mounts: &[String],
    forwards: &[String],
) -> Result<(), Failure> {
    for spec in secrets {
        spec.parse::<SecretSpec>()
            .map_err(|e| invalid_secret(spec, &e))?;
    }
    for spec in mounts {
        check_mount(spec)?;
    }
    parse_forwards(forwards)?;
    Ok(())
}

fn invalid_secret(spec: &str, e: &str) -> Failure {
    match redan::spec::secret_env_name(spec) {
        Some(env) => Failure::from(format!("invalid --secret spec for {env}: {e}")),
        None => Failure::from(format!("invalid --secret spec: {e}")),
    }
}

/// A mount and the directory on the host that it leads to.
pub(crate) struct Mount {
    spec: MountSpec,
    source: PathBuf,
}

/// The mounts of a session. It only uses the sources from here and doesn't resolve
/// them again, since the guest of another session could swap in a link meanwhile.
pub(crate) fn mounts(cfg: &LaunchRequest) -> Result<Vec<Mount>, Failure> {
    let guest_dirs = guest_dirs(cfg)?;
    let mut mounts = Vec::new();
    for spec in &cfg.mount_specs {
        let spec = check_mount(spec)?;
        let source = redan::links::resolve(Path::new(&spec.host), &guest_dirs)?;
        mounts.push(Mount { spec, source });
    }
    Ok(mounts)
}

/// Refuse an audit log that a link in your project or a mount leads out of there.
/// `--log-file` is open already when a session starts, and it never comes from a
/// config.
pub(crate) fn check_audit_log(cfg: &LaunchRequest) -> Result<(), Failure> {
    if let Some(path) = &cfg.audit_log_path {
        redan::links::resolve(Path::new(path), &guest_dirs(cfg)?)?;
    }
    Ok(())
}

/// Open the log that `--audit-log` or your config names, or the session's own.
fn open_audit_log(cfg: &LaunchRequest, session_id: &str, dirs: &Dirs) -> Result<File, Failure> {
    let opened = match &cfg.audit_log_path {
        Some(path) => redan::links::open_to_append(Path::new(path), &guest_dirs(cfg)?),
        // It's in redan's own directory, and a link on the way there is yours.
        None => File::options()
            .create(true)
            .append(true)
            .open(session::audit_log_path(session_id, dirs))
            .map_err(|e| e.to_string()),
    };
    opened.map_err(|e| Failure::from(format!("error: cannot open the audit log: {e}")))
}

/// Where a guest can make links: your project and every mount.
fn guest_dirs(cfg: &LaunchRequest) -> Result<Vec<PathBuf>, Failure> {
    let mut dirs = vec![cfg.project.clone()];
    for spec in &cfg.mount_specs {
        let host = check_mount(spec)?.host;
        let source = std::fs::canonicalize(&host)
            .map_err(|e| Failure::from(format!("error: cannot resolve {host}: {e}")))?;
        dirs.push(source);
    }
    Ok(dirs)
}

/// What the filter has to know about git in your project and in every mount. A
/// repository can keep its hooks in another one, so each mount needs the paths
/// of all of them.
pub(crate) fn git_paths(project: &Path, mounts: &[Mount]) -> Result<GitPaths, Failure> {
    // Without a mount, the guest can't change any of them.
    if mounts.is_empty() {
        return Ok(GitPaths::default());
    }
    let mut dirs = vec![project.to_path_buf()];
    for mount in mounts {
        if !dirs.contains(&mount.source) {
            dirs.push(mount.source.clone());
        }
    }
    Ok(redan::git::find_paths(&dirs)?)
}

/// The mount `spec` names, if its guest path is one redan allows and its
/// source exists outside any `.git` directory.
fn check_mount(spec: &str) -> Result<MountSpec, Failure> {
    let mount = MountSpec::parse(spec);
    if let Err(msg) = validate_guest_path(&mount.guest) {
        return Err(Failure::from(format!("invalid mount '{spec}': {msg}")));
    }
    if !Path::new(&mount.host).exists() {
        return Err(Failure::from(format!(
            "mount source does not exist: {}",
            mount.host
        )));
    }
    // The paths in such a mount don't have `.git` in them, so the filter's rules
    // for it wouldn't match.
    if std::fs::canonicalize(&mount.host).is_ok_and(|p| redan::git::in_git_dir(&p)) {
        return Err(Failure::from(format!(
            "mount source is inside a .git directory, whose config and hooks host git \
             runs: {}",
            mount.host
        )));
    }
    Ok(mount)
}

/// The forwards `specs` name, each guest port at most once.
pub(crate) fn parse_forwards(specs: &[String]) -> Result<Vec<ForwardSpec>, Failure> {
    let mut forwards: Vec<ForwardSpec> = Vec::new();
    for spec in specs {
        let fwd: ForwardSpec = spec
            .parse()
            .map_err(|e| Failure::from(format!("invalid --forward spec '{spec}': {e}")))?;
        if forwards.iter().any(|f| f.guest_port == fwd.guest_port) {
            return Err(Failure::from(format!(
                "duplicate forward guest port: {}",
                fwd.guest_port
            )));
        }
        forwards.push(fwd);
    }
    Ok(forwards)
}

/// Parse secret spec: `ENV_VAR=real_value:host1,host2`
///
/// The last `:` separates value from hosts (values may contain colons).
pub(crate) fn parse_secret(spec: &str) -> Result<(String, SecretBinding), String> {
    let spec: SecretSpec = spec.parse()?;
    let real_value = redan::provider::resolve(spec.reference())
        .map_err(|e| format!("failed to resolve secret: {e}"))?;
    let binding =
        SecretBinding::new(&spec.env, real_value, spec.hosts).map_err(|e| e.to_string())?;
    Ok((spec.env, binding))
}

/// The hosts a `--secret` spec binds its value to, empty for a spec that
/// doesn't parse.
pub(crate) fn secret_spec_hosts(spec: &str) -> Vec<String> {
    spec.parse::<SecretSpec>()
        .map(|spec| spec.hosts)
        .unwrap_or_default()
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
) -> Result<Vec<String>, Failure> {
    let mut specs: Vec<String> = cli_secrets.to_vec();
    if let Some(path) = secret_file {
        let file_specs =
            read_secret_file(path).map_err(|e| Failure::from(format!("error: {e}")))?;
        specs.extend(file_specs);
    }
    Ok(specs)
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
/// Uses `--` to separate runuser flags from the command. `runuser -c` would
/// start a new terminal session, and interactive agents need the guest's TTY.
/// `command` must be a single command: in `a; b`, only `a` would run as the user.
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
/// session's `[files]` rules. If it can't, the session doesn't start, since it
/// must not see the directory unfiltered.
fn start_filter(
    session_id: &str,
    tag: &str,
    source: &Path,
    cfg: &LaunchRequest,
    git_paths: &GitPaths,
    audit_log_path: &Path,
    dirs: &Dirs,
) -> Result<FilterProcess, Failure> {
    let mountpoint = session::mounts_dir(session_id, dirs).join(tag);
    if let Err(e) = std::fs::create_dir_all(&mountpoint) {
        return Err(Failure::from(format!(
            "error: cannot create {}: {e}",
            mountpoint.display()
        )));
    }
    let (base, _) = redan::filter::base_and_root(source, &cfg.project);
    let mut read_only = redan::filter::patterns_for_paths(&git_paths.protected, base);
    read_only.extend(redan::filter::patterns_for_mount(
        &cfg.read_only,
        source,
        &cfg.project,
    ));
    let config = FilterConfig {
        source: source.to_path_buf(),
        base: base.to_path_buf(),
        mountpoint,
        hide: redan::filter::patterns_for_mount(&cfg.hide, source, &cfg.project),
        read_only,
        git_dirs: redan::filter::paths_below(&git_paths.git_dirs, base),
        audit_log: Some(audit_log_path.to_path_buf()),
    };
    FilterProcess::start(&config).map_err(|e| Failure::from(format!("error: {e}")))
}

/// The user's command in the guest, as a script. It can be several commands,
/// like `a; b` or `a & b`, and in a file of its own all of them run as the same
/// user and in the same directory.
const GUEST_COMMAND: &str = "/run/redan/command.sh";

/// Git's system config in the guest, for a repository whose own config is
/// read-only. By default, git writes the upstream of a new branch in there, and
/// `git switch` fails if it can't. `git push` needs one too, unless it goes by
/// the name of the branch. The image's own config in front of it may not end
/// with a line break.
const GUEST_GIT_CONFIG: &str = "
[branch]
\tautoSetupMerge = false
[push]
\tdefault = current
";

/// What a session hands its guest through the per-session share (see
/// [`vm::SESSION_SHARE`]).
struct SessionShare<'a> {
    ca_pem: &'a str,
    /// The guest's `/etc/redan/policy`.
    policy: &'a str,
    stage_files: &'a [(PathBuf, String, String)],
    boot_script: &'a str,
    session_script: &'a str,
    /// The guest's [`GUEST_COMMAND`].
    command: &'a str,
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
        std::fs::write(dir.join("gitconfig"), GUEST_GIT_CONFIG)?;
        std::fs::write(dir.join("boot.sh"), self.boot_script)?;
        std::fs::write(dir.join("session.sh"), self.session_script)?;
        std::fs::write(dir.join("command.sh"), self.command)?;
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
            command: "command",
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
    fn a_bad_secret_spec_is_named_by_its_env_var_and_nothing_else() {
        for (spec, expected) in [
            (
                "DB=postgres://user:hunter2@db",
                "invalid --secret spec for DB: secret hosts are exact hostnames",
            ),
            (
                "postgres://user:hunter2=x:api.github.com",
                "invalid --secret spec: env names are",
            ),
        ] {
            let error = check_specs(&[spec.into()], &[], &[])
                .unwrap_err()
                .to_string();

            assert!(error.starts_with(expected), "{error}");
            assert!(!error.contains("hunter2"), "{error}");
        }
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
