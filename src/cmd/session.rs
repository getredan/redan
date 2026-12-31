//! `redan sessions`, `redan attach` and `redan stop`.

use std::time::{Duration, Instant};

use redan::dirs::Dirs;
use redan::session;

use crate::cmd::Failure;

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
pub(crate) fn show(id: &str, dirs: &Dirs) -> Result<(), Failure> {
    if !session::valid_session_id(id) {
        return Err(Failure::from(format!("invalid session ID: {id}")));
    }
    let meta = session::load(id, dirs)?;
    println!("session:  {}", meta.id);
    println!("status:   {}", status_label(&meta));
    println!("image:    {}", meta.image.as_deref().unwrap_or("-"));
    println!("command:  {}", meta.command);
    println!("started:  {}", meta.started_at);
    println!("pid:      {}", meta.process.pid);
    println!("files:");
    if let Ok(entries) = std::fs::read_dir(session::session_dir(id, dirs)) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let size = entry.metadata().map_or(0, |m| m.len());
            println!("  {} ({size} bytes)", name.to_string_lossy());
        }
    }
    Ok(())
}

/// `redan sessions remove`: one session, or every one that has exited.
pub(crate) fn remove(id: Option<String>, dirs: &Dirs) -> Result<(), Failure> {
    if let Some(id) = id {
        if !session::valid_session_id(&id) {
            return Err(Failure::from(format!("invalid session ID: {id}")));
        }
        if !session::session_dir(&id, dirs).exists() {
            return Err(Failure::from(format!("session {id} not found")));
        }
        session::remove(&id, dirs)
            .map_err(|e| Failure::from(format!("cannot remove session {id}: {e}")))?;
        eprintln!("removed session {id}");
    } else {
        let mut removed = 0;
        for s in session::list_sessions(dirs) {
            if s.is_running() {
                continue;
            }
            match session::remove(&s.id, dirs) {
                Ok(()) => removed += 1,
                Err(e) => eprintln!("cannot remove session {}: {e}", s.id),
            }
        }
        eprintln!("removed {removed} exited session(s)");
    }
    Ok(())
}

/// The session `id_or_name` names, or the newest one.
fn find(id_or_name: Option<&str>, dirs: &Dirs) -> Result<session::SessionMeta, Failure> {
    if let Some(meta) = session::find_session(id_or_name, dirs) {
        return Ok(meta);
    }
    match id_or_name {
        Some(q) => Err(Failure::from(format!("session '{q}' not found"))),
        None => Err(Failure::from("no sessions found")),
    }
}

/// `redan attach`: say that it doesn't work yet, and where the log is.
pub(crate) fn attach(id_or_name: Option<&str>, dirs: &Dirs) -> Result<(), Failure> {
    let meta = find(id_or_name, dirs)?;
    let reason = "redan can't attach to a session yet \
                  (https://github.com/getredan/redan/issues/3)";
    // A session that logs to stderr has no log file.
    let log_path = session::log_path(&meta.id, dirs);
    if log_path.exists() {
        return Err(Failure::from(format!(
            "{reason}. This session's log is {}",
            log_path.display()
        )));
    }
    Err(Failure::from(reason))
}

/// Delete the directory session `id` shared with its guest. It holds copies of
/// your credentials, so you get a warning if it can't be deleted.
pub(crate) fn remove_guest_share_or_warn(id: &str, dirs: &Dirs) {
    if let Err(e) = session::remove_guest_share(id, dirs) {
        let share = session::guest_share_dir(id, dirs);
        eprintln!("warning: cannot remove {}: {e}", share.display());
    }
}

/// Call [`remove_guest_share_or_warn`] for every session that isn't running
/// anymore. A session does that itself when it ends, but not if it crashed or
/// was killed.
pub(crate) fn remove_leftover_guest_shares(dirs: &Dirs) {
    for session in session::list_sessions(dirs) {
        if !session.is_running() {
            remove_guest_share_or_warn(&session.id, dirs);
        }
    }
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

/// Wait until the session isn't running anymore, for three seconds at most.
/// Returns whether it stopped.
fn wait_for_exit(meta: &session::SessionMeta) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    while meta.is_running() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

/// `redan stop`: ask a session to stop, and kill it if it doesn't.
pub(crate) fn stop(id_or_name: Option<&str>, dirs: &Dirs) -> Result<(), Failure> {
    let mut meta = find(id_or_name, dirs)?;

    if !meta.is_running() {
        // It couldn't do this itself if it crashed or was killed.
        remove_guest_share_or_warn(&meta.id, dirs);
        return Err(Failure::from(format!("session {} is not running", meta.id)));
    }

    let pid = meta.process.pid;
    let target =
        kill_target(pid).map_err(|e| Failure::from(format!("session {}: {e}", meta.id)))?;

    eprintln!("stopping session {} (pid {pid})...", meta.id);

    send_signal(target, libc::SIGTERM)
        .map_err(|e| Failure::from(format!("failed to send SIGTERM: {e}")))?;
    if !wait_for_exit(&meta) {
        eprintln!("session {} did not exit, sending SIGKILL", meta.id);
        // This fails if the process has exited since the last check, and the
        // wait below notices that.
        let _ = send_signal(target, libc::SIGKILL);
        if !wait_for_exit(&meta) {
            return Err(Failure::from(format!(
                "session {} is still running after SIGKILL",
                meta.id
            )));
        }
    }

    // A session deletes its copies of your credentials when it gets SIGTERM,
    // but one that was killed can't.
    let share_removed = session::remove_guest_share(&meta.id, dirs);
    let status_saved = meta.finish(session::SessionStatus::Stopped, dirs);
    share_removed.map_err(|e| {
        Failure::from(format!(
            "session {} stopped, but {} can't be removed: {e}",
            meta.id,
            session::guest_share_dir(&meta.id, dirs).display()
        ))
    })?;
    status_saved.map_err(|e| {
        Failure::from(format!(
            "session {} stopped, but its status can't be saved: {e}",
            meta.id
        ))
    })?;
    eprintln!("session {} stopped", meta.id);
    Ok(())
}

fn status_label(s: &session::SessionMeta) -> &'static str {
    match &s.status {
        session::SessionStatus::Running if s.is_running() => "running",
        session::SessionStatus::Running => "exited",
        session::SessionStatus::Finished => "finished",
        session::SessionStatus::Failed => "failed",
        session::SessionStatus::Stopped => "stopped",
    }
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn attach_says_it_does_not_work_yet_and_where_the_log_is() {
        let home = tempfile::tempdir().unwrap();
        let dirs = Dirs::from_env(|var| match var {
            "HOME" => Some(home.path().into()),
            _ => None,
        })
        .unwrap();
        let with_log = session::SessionMeta::new("aa11", None, "bash").unwrap();
        with_log.save(&dirs).unwrap();
        let log_path = session::log_path("aa11", &dirs);
        std::fs::write(&log_path, "").unwrap();
        let without_log = session::SessionMeta::new("bb22", None, "bash").unwrap();
        without_log.save(&dirs).unwrap();

        let with_log = attach(Some("aa11"), &dirs).unwrap_err().to_string();
        let without_log = attach(Some("bb22"), &dirs).unwrap_err().to_string();

        let reason = "redan can't attach to a session yet \
                      (https://github.com/getredan/redan/issues/3)";
        assert_eq!(
            with_log,
            format!("{reason}. This session's log is {}", log_path.display())
        );
        assert_eq!(without_log, reason);
    }

    /// Dirs under `home` with a running session `aa11` that has a file in its
    /// guest share, and the session's process.
    fn running_session(home: &std::path::Path) -> (Dirs, std::process::Child) {
        let dirs = Dirs::from_env(|var| (var == "HOME").then(|| home.into())).unwrap();
        let process = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let mut meta = session::SessionMeta::new("aa11", None, "bash").unwrap();
        meta.process = session::Process::find(process.id()).unwrap();
        meta.save(&dirs).unwrap();
        let share = session::guest_share_dir("aa11", &dirs);
        std::fs::create_dir(&share).unwrap();
        std::fs::write(share.join("ca.pem"), "PEM").unwrap();
        (dirs, process)
    }

    /// The guest of a running session may not have read its share yet.
    #[test]
    fn leftover_guest_shares_are_deleted_but_not_those_of_running_sessions() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, mut process) = running_session(home.path());
        let share = session::guest_share_dir("aa11", &dirs);

        remove_leftover_guest_shares(&dirs);
        let kept_while_running = share.exists();
        process.kill().unwrap();
        process.wait().unwrap();
        remove_leftover_guest_shares(&dirs);

        assert!(kept_while_running);
        assert!(!share.exists());
    }

    #[test]
    fn stop_deletes_the_guest_share_of_a_session_that_was_killed() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, mut process) = running_session(home.path());
        process.kill().unwrap();
        process.wait().unwrap();

        let error = stop(Some("aa11"), &dirs).unwrap_err().to_string();

        assert_eq!(error, "session aa11 is not running");
        assert!(!session::guest_share_dir("aa11", &dirs).exists());
    }

    /// The share holds copies of your credentials, so you have to know.
    #[test]
    fn stop_says_when_it_cannot_delete_the_guest_share() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, mut process) = running_session(home.path());
        let share = session::guest_share_dir("aa11", &dirs);
        std::fs::set_permissions(&share, Permissions::from_mode(0o500)).unwrap();

        let error = stop(Some("aa11"), &dirs).unwrap_err().to_string();
        process.wait().unwrap();
        // So the temp directory can be deleted.
        std::fs::set_permissions(&share, Permissions::from_mode(0o700)).unwrap();

        let expected = format!(
            "session aa11 stopped, but {} can't be removed: ",
            share.display()
        );
        assert!(error.starts_with(&expected), "{error}");
        let sessions = session::list_sessions(&dirs);
        assert_eq!(status_label(&sessions[0]), "stopped");
    }

    #[test]
    fn stop_says_when_it_cannot_save_the_status() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, mut process) = running_session(home.path());
        let meta_path = session::session_dir("aa11", &dirs).join("meta.json");
        std::fs::set_permissions(&meta_path, Permissions::from_mode(0o400)).unwrap();

        let error = stop(Some("aa11"), &dirs).unwrap_err().to_string();
        process.wait().unwrap();

        let expected = format!(
            "session aa11 stopped, but its status can't be saved: cannot write {}: ",
            meta_path.display()
        );
        assert!(error.starts_with(&expected), "{error}");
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
