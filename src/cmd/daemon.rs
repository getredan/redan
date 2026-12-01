//! The detached-session handoff: `redan exec --detach` writes the request
//! and starts `redan daemon`, which reads it back and runs the session.

use redan::dirs::Dirs;
use redan::session;

use crate::cmd;

/// Write `request` for a new session and start `redan daemon` on it, then
/// return once the daemon runs.
pub(crate) fn spawn(request: &cmd::exec::LaunchRequest, dirs: &Dirs) {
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

/// `redan daemon`: read the request [`spawn`] wrote, apply the policy again
/// and run the session.
pub(crate) fn serve(session_id: &str, policy: Option<&redan::policy::Loaded>, dirs: &Dirs) {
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
