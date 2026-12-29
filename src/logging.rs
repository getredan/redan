//! Where redan's own log lines go: stderr, `--log-file`, or a session's
//! `redan.log`.

use std::path::Path;

use env_logger::Env;

use crate::cmd::Failure;

/// Point stderr (fd 2) at `file`. The file stays open and owned by the caller.
fn point_stderr_at(file: &std::fs::File) -> std::io::Result<()> {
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

/// Send log lines to `log_file`, or to stderr without one. stderr itself stays
/// on your terminal until a session starts, so you see prompts and errors.
pub(crate) fn init(log_file: Option<&Path>) -> Result<(), Failure> {
    let env = Env::default().default_filter_or("info");
    let mut builder = env_logger::Builder::from_env(env);
    if let Some(path) = log_file {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| Failure::from(format!("cannot open log file {}: {e}", path.display())))?;
        builder.target(env_logger::Target::Pipe(Box::new(file)));
    }
    // try_init: no-op if logger already initialized (interactive re-init)
    builder.try_init().ok();
    Ok(())
}

/// stderr while it goes to a log file. Dropping this points it back at your
/// terminal.
pub(crate) struct RedirectedStderr {
    original: std::fs::File,
}

impl Drop for RedirectedStderr {
    fn drop(&mut self) {
        // If this fails, there's no terminal left to report it to.
        let _ = point_stderr_at(&self.original);
    }
}

/// Send stderr, and the log lines that go there, to the file at `path` until
/// the returned value is dropped.
pub(crate) fn redirect_stderr(path: &Path) -> std::io::Result<RedirectedStderr> {
    use std::os::fd::AsFd as _;

    let original = std::io::stderr().as_fd().try_clone_to_owned()?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    point_stderr_at(&file)?;
    Ok(RedirectedStderr {
        original: original.into(),
    })
}
