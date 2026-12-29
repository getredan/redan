//! Signals that end a session.

use std::sync::atomic::{AtomicBool, Ordering};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn request_stop(_signal: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

/// Catch the signals that ask a session to stop, and return the flag they set.
///
/// `redan stop` sends SIGTERM, and closing the terminal window sends SIGHUP.
/// Both kill a process by default, so the session would never get to delete
/// its copies of your credentials.
///
/// # Errors
///
/// Returns the OS error if a handler can't be installed.
pub(crate) fn catch_stop_signals() -> std::io::Result<&'static AtomicBool> {
    let handler = request_stop as *const () as libc::sighandler_t;
    for signal in [libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: `signal` is a valid signal that can be caught, and `handler`
        // is an `extern "C" fn(c_int)` that lives as long as the program. It
        // only stores to an atomic, which is async-signal-safe.
        let previous = unsafe { libc::signal(signal, handler) };
        if previous == libc::SIG_ERR {
            return Err(std::io::Error::last_os_error());
        }
        if previous == libc::SIG_IGN {
            // `nohup` starts redan with SIGHUP ignored, so leave it ignored.
            // SAFETY: `signal` is the same valid signal as above, and SIG_IGN
            // is a constant, not a function that could be called.
            unsafe { libc::signal(signal, libc::SIG_IGN) };
        }
    }
    Ok(&STOP_REQUESTED)
}
