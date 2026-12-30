//! What a session does with the signals it gets.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether a signal from [`catch_stop_signals`] arrived.
pub(crate) static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn request_stop(_signal: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

/// Catch the signals that ask a session to stop. They set [`STOP_REQUESTED`]
/// from now on.
///
/// `redan stop` sends SIGTERM, and closing the terminal window sends SIGHUP.
/// Both kill a process by default, so the session would never get to delete
/// its copies of your credentials.
///
/// The VM process inherits this and doesn't react to these signals either.
/// The session ends it with SIGKILL.
///
/// # Errors
///
/// Returns the OS error if a handler can't be installed.
pub(crate) fn catch_stop_signals() -> io::Result<()> {
    let handler = request_stop as *const () as libc::sighandler_t;
    for signal in [libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: `signal` is a valid signal that can be caught, and `handler`
        // is an `extern "C" fn(c_int)` that lives as long as the program. It
        // only stores to an atomic, which is async-signal-safe. glibc and musl
        // keep it installed after the first signal.
        let previous = unsafe { libc::signal(signal, handler) };
        if previous == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
        if previous == libc::SIG_IGN {
            // `nohup` starts redan with SIGHUP ignored, so leave it ignored.
            // SAFETY: `signal` is the same valid signal as above, and SIG_IGN
            // is a constant, not a function that could be called.
            unsafe { libc::signal(signal, libc::SIG_IGN) };
        }
    }
    Ok(())
}

/// Ignore Ctrl-C in this process, so it only reaches the guest.
///
/// The terminal sends SIGINT to the whole foreground process group. The VM
/// process passes it on to the guest, whose agent handles it or exits, and
/// redan then cleans up as it does whenever the guest exits.
///
/// Call this once the VM has booted, because the VM process would inherit it.
///
/// # Errors
///
/// Returns the OS error if SIGINT can't be ignored.
pub(crate) fn leave_ctrl_c_to_the_guest() -> io::Result<()> {
    // SAFETY: SIGINT is a valid signal that can be ignored, and SIG_IGN is a
    // constant, not a function that could be called.
    let previous = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
    if previous == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
