//! Detached sessions: `redan exec --detach` starts `redan daemon` and hands it
//! the request through a pipe, so the secrets in it never touch the disk.

use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use redan::dirs::Dirs;
use redan::session;

use crate::cmd::{self, Failure};

/// Start `request` as a detached session and say how to follow and stop it.
pub(crate) fn spawn(request: &cmd::exec::LaunchRequest, dirs: &Dirs) -> Result<(), Failure> {
    let session_id = session::new_id();
    let name_display = request
        .session_name
        .as_deref()
        .map_or(String::new(), |n| format!(" ({n})"));
    // Ctrl-C doesn't reach the daemon, so say which session it is before it
    // runs.
    eprintln!("starting session {session_id}{name_display} (detached)");
    if let Err(e) = start(request, &session_id, dirs) {
        // `redan sessions` doesn't list it, so nothing else would delete it.
        let _ = session::remove(&session_id, dirs);
        return Err(e);
    }

    eprintln!("  redan logs {session_id} -f  tail logs");
    eprintln!("  redan stop {session_id}     stop session");
    Ok(())
}

/// Start `redan daemon` for session `session_id`, hand it `request`, and wait
/// until the session is listed. Its guest boots after that.
fn start(request: &cmd::exec::LaunchRequest, session_id: &str, dirs: &Dirs) -> Result<(), Failure> {
    session::create_dir(session_id, dirs)?;
    let log_path = session::log_path(session_id, dirs);
    let cannot_log = |e| Failure::from(format!("cannot create {}: {e}", log_path.display()));
    let stderr = std::fs::File::create(&log_path).map_err(cannot_log)?;
    let stdout = stderr.try_clone().map_err(cannot_log)?;

    let exe = std::env::current_exe()
        .map_err(|e| Failure::from(format!("cannot find redan itself: {e}")))?;
    let mut daemon = Command::new(exe)
        .args(["daemon", "--session", session_id])
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(stderr)
        // Ctrl-C in the script that started the session would end it too.
        .process_group(0)
        .spawn()
        .map_err(|e| Failure::from(format!("cannot start the session: {e}")))?;
    if let Some(stdin) = daemon.stdin.take() {
        // If this fails, the daemon has exited or can't read the request. Its
        // log says why, and `wait_until_listed` reports that.
        let _ = serde_json::to_writer(stdin, request);
    }
    wait_until_listed(&mut daemon, session_id, dirs)
}

/// Wait until `daemon` has saved its session's metadata. From then on `redan
/// sessions` lists the session, and `redan stop` ends it.
fn wait_until_listed(daemon: &mut Child, session_id: &str, dirs: &Dirs) -> Result<(), Failure> {
    loop {
        // Check this first, because the daemon may save the metadata and exit
        // in between.
        let exited = daemon
            .try_wait()
            .map_err(|e| Failure::from(format!("cannot wait for the session: {e}")))?;
        if session::load(session_id, dirs).is_ok() {
            return Ok(());
        }
        if exited.is_some() {
            let log = std::fs::read_to_string(session::log_path(session_id, dirs));
            return Err(Failure::from(format!(
                "the session didn't start:\n{}",
                log.unwrap_or_default().trim_end()
            )));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// `redan daemon`: read the request that [`start`] hands over, apply the policy
/// again and run the session.
pub(crate) fn serve(
    session_id: &str,
    policy: Option<&redan::policy::Loaded>,
    dirs: &Dirs,
) -> Result<i32, Failure> {
    if !session::valid_session_id(session_id) {
        return Err(Failure::from(format!("invalid session ID: {session_id}")));
    }
    let mut request: cmd::exec::LaunchRequest = serde_json::from_reader(std::io::stdin().lock())
        .map_err(|e| Failure::from(format!("cannot read what to run: {e}")))?;
    // The daemon has no terminal.
    request.interactive = false;
    cmd::policy::enforce(policy, &mut request, dirs)?;
    cmd::exec::run(
        &request,
        session_id,
        cmd::exec::LogDestination::Stderr,
        dirs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_that_does_not_start_says_why() {
        let home = tempfile::tempdir().unwrap();
        let dirs = Dirs::from_env(|var| (var == "HOME").then(|| home.path().into())).unwrap();
        session::create_dir("aa11", &dirs).unwrap();
        std::fs::write(
            session::log_path("aa11", &dirs),
            "cannot read what to run\n",
        )
        .unwrap();
        let mut daemon = Command::new("false").spawn().unwrap();

        let error = wait_until_listed(&mut daemon, "aa11", &dirs).unwrap_err();

        assert_eq!(
            error.to_string(),
            "the session didn't start:\ncannot read what to run"
        );
    }

    /// `redan sessions` lists it, so that's where you see how it ended.
    #[test]
    fn a_session_that_ended_at_once_did_start() {
        let home = tempfile::tempdir().unwrap();
        let dirs = Dirs::from_env(|var| (var == "HOME").then(|| home.path().into())).unwrap();
        let meta = session::SessionMeta::new("aa11", None, "bash").unwrap();
        meta.save(&dirs).unwrap();
        let mut daemon = Command::new("false").spawn().unwrap();
        daemon.wait().unwrap();

        wait_until_listed(&mut daemon, "aa11", &dirs).unwrap();
    }
}
