//! The project filter process: `redan fuse-filter`, started by a session for
//! each project share (see [`redan::filter`]).

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use redan::filter::FilterConfig;

/// What the filter process prints once its mount is up.
const READY: &str = "ready";

/// Run as `redan fuse-filter <session-pid>`: read a [`FilterConfig`] as JSON
/// from stdin, mount the filter and serve it until the session kills this
/// process. Returns the exit code.
pub(crate) fn serve(session_pid: u32) -> i32 {
    // Die with the session process, so a filter never outlives it. The
    // signal comes when the thread that started this process exits, which
    // is the session's main thread.
    // SAFETY: prctl(PR_SET_PDEATHSIG) takes the signal number as an unsigned
    // long and touches no memory. SIGKILL is a valid signal.
    let ret = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) };
    // The session may already have died before the death signal was set. This
    // process then has another parent, which isn't always init: a desktop
    // session's `systemd --user` takes over orphans too.
    if ret != 0 || std::os::unix::process::parent_id() != session_pid {
        eprintln!("error: the project filter lost its session");
        return 1;
    }
    let config: FilterConfig = match serde_json::from_reader(std::io::stdin()) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("error: invalid project filter config: {e}");
            return 1;
        }
    };
    let ready = || {
        let mut stdout = std::io::stdout();
        let _ = writeln!(stdout, "{READY}");
        let _ = stdout.flush();
    };
    match redan::filter::serve(&config, ready) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// A running `redan fuse-filter`. Dropping it unmounts the filtered view and
/// ends the process.
pub(crate) struct FilterProcess {
    child: Child,
    mountpoint: PathBuf,
}

impl FilterProcess {
    /// Start a filter for `config` and wait until its mount is up.
    ///
    /// # Errors
    ///
    /// Returns a message if the process can't start or exits before it
    /// mounted. The filter prints its own error on stderr.
    pub(crate) fn start(config: &FilterConfig) -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| format!("cannot find redan itself: {e}"))?;
        let child = Command::new(exe)
            .arg("fuse-filter")
            .arg(std::process::id().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // Ctrl-C and a closed terminal send their signal to the session's
            // whole process group. Without a group of its own the filter would
            // die while the guest still uses your project.
            .process_group(0)
            .spawn()
            .map_err(|e| format!("cannot start the project filter: {e}"))?;
        // From here on, dropping `process` on an error kills the child.
        let mut process = Self {
            child,
            mountpoint: config.mountpoint.clone(),
        };
        if let Some(stdin) = process.child.stdin.take() {
            serde_json::to_writer(stdin, config)
                .map_err(|e| format!("cannot configure the project filter: {e}"))?;
        }
        let mut line = String::new();
        if let Some(stdout) = process.child.stdout.take() {
            let _ = BufReader::new(stdout).read_line(&mut line);
        }
        if line.trim_end() != READY {
            return Err(format!(
                "the project filter for {} didn't start",
                config.source.display()
            ));
        }
        Ok(process)
    }

    /// Where the filtered view is mounted.
    pub(crate) fn mountpoint(&self) -> &std::path::Path {
        &self.mountpoint
    }
}

impl Drop for FilterProcess {
    fn drop(&mut self) {
        // `auto_unmount` also unmounts when the filter dies, but only a moment
        // later, and not at all if the kernel hasn't talked to the filter yet.
        // `-z` unmounts even if a VM still uses the mount.
        let _ = Command::new("fusermount3")
            .args(["-u", "-z", "--"])
            .arg(&self.mountpoint)
            // It complains if the filter didn't get as far as mounting.
            .stderr(Stdio::null())
            // Pressing Ctrl-C again must not stop it.
            .process_group(0)
            .status();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
