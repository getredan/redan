//! `redan sessions`, `redan attach` and `redan stop`.

use redan::dirs::Dirs;
use redan::session;

/// `redan sessions`: every session with its status.
pub(crate) fn list(dirs: &Dirs) {
    let sessions = session::list_sessions(dirs);
    if sessions.is_empty() {
        eprintln!("no sessions. Run: redan exec");
    } else {
        for s in &sessions {
            let status = status_label(s);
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

/// `redan sessions show`.
pub(crate) fn show(id: &str, dirs: &Dirs) {
    if !session::valid_session_id(id) {
        eprintln!("invalid session ID: {id}");
        std::process::exit(1);
    }
    let dir = session::session_dir(id, dirs);
    let meta_path = dir.join("meta.json");
    if let Ok(content) = std::fs::read_to_string(&meta_path) {
        let meta: session::SessionMeta = serde_json::from_str(&content).unwrap_or_else(|e| {
            eprintln!("corrupt session metadata: {e}");
            std::process::exit(1);
        });
        println!("session:  {}", meta.id);
        println!("status:   {}", status_label(&meta));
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

/// `redan sessions remove`: one session, or every one that has exited.
pub(crate) fn remove(id: Option<String>, dirs: &Dirs) {
    if let Some(id) = id {
        if !session::valid_session_id(&id) {
            eprintln!("invalid session ID: {id}");
            std::process::exit(1);
        }
        let dir = session::session_dir(&id, dirs);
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
        let sessions = session::list_sessions(dirs);
        let mut removed = 0;
        for s in &sessions {
            let is_dead = matches!(
                s.status,
                session::SessionStatus::Finished | session::SessionStatus::Failed
            ) || (matches!(s.status, session::SessionStatus::Running)
                && !s.is_alive());
            if is_dead {
                let dir = session::session_dir(&s.id, dirs);
                if std::fs::remove_dir_all(&dir).is_ok() {
                    removed += 1;
                }
            }
        }
        eprintln!("removed {removed} exited session(s)");
    }
}

pub(crate) fn attach(id_or_name: Option<&str>, dirs: &Dirs) {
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

pub(crate) fn stop(id_or_name: Option<&str>, dirs: &Dirs) {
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

fn status_label(s: &session::SessionMeta) -> &'static str {
    match &s.status {
        session::SessionStatus::Running if s.is_alive() => "running",
        session::SessionStatus::Running => "exited",
        session::SessionStatus::Finished => "finished",
        session::SessionStatus::Failed => "failed",
    }
}

#[cfg(test)]
mod tests {
    use super::kill_target;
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
