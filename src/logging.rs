//! Where redan's own log lines go: stderr, `--log-file`, or a session's
//! `redan.log`.

use env_logger::Env;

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

pub(crate) fn init(log_file: Option<&str>) {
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
pub(crate) fn redirect_logs_to_file(path: &std::path::Path) {
    if let Ok(file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        && let Err(e) = redirect_stderr_to(&file)
    {
        eprintln!("cannot redirect stderr to the session log: {e}");
    }
}
