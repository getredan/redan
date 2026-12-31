//! Terminal handling utilities.

use std::io::{self, IsTerminal};
use std::mem::MaybeUninit;
use std::os::fd::RawFd;
use std::sync::Mutex;

#[must_use]
pub fn stdin_is_tty() -> bool {
    io::stdin().is_terminal()
}

/// Read the host terminal's window size (columns, rows).
/// Returns None if stdin is not a TTY or the ioctl fails.
#[must_use]
pub fn host_terminal_size() -> Option<(u16, u16)> {
    if !stdin_is_tty() {
        return None;
    }
    let mut ws = MaybeUninit::<libc::winsize>::uninit();
    // SAFETY: `ioctl(TIOCGWINSZ)` writes one `winsize` through its third
    // argument. `ws.as_mut_ptr()` points to writable, properly aligned memory
    // of exactly that type, and STDIN_FILENO is a valid descriptor number
    // (a closed one makes the call fail with EBADF instead).
    let ret = unsafe { libc::ioctl(libc::STDIN_FILENO, libc::TIOCGWINSZ, ws.as_mut_ptr()) };
    if ret != 0 {
        return None;
    }
    // SAFETY: the ioctl above returned 0, so the kernel filled in every field
    // of `ws`. `winsize` is four `c_ushort`s, for which any bit pattern is valid.
    let ws = unsafe { ws.assume_init() };
    if ws.ws_col > 0 && ws.ws_row > 0 {
        Some((ws.ws_col, ws.ws_row))
    } else {
        None
    }
}

/// The terminal that libkrun puts into raw mode: the first of stdin, stdout and
/// stderr that is one.
fn raw_mode_terminal() -> Option<RawFd> {
    if io::stdin().is_terminal() {
        Some(libc::STDIN_FILENO)
    } else if io::stdout().is_terminal() {
        Some(libc::STDOUT_FILENO)
    } else if io::stderr().is_terminal() {
        Some(libc::STDERR_FILENO)
    } else {
        None
    }
}

/// Read the termios settings of `terminal`.
fn get_termios(terminal: RawFd) -> io::Result<libc::termios> {
    let mut termios = MaybeUninit::<libc::termios>::uninit();
    // SAFETY: `tcgetattr` writes one `termios` through its second argument.
    // `termios.as_mut_ptr()` points to writable, properly aligned memory of
    // that type. A closed or invalid descriptor makes the call fail with EBADF.
    let ret = unsafe { libc::tcgetattr(terminal, termios.as_mut_ptr()) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `tcgetattr` returned 0, so it filled in the whole struct. All
    // fields of `termios` are integers or integer arrays, so any bit pattern
    // is valid.
    Ok(unsafe { termios.assume_init() })
}

/// Apply termios settings to `terminal` immediately.
fn set_termios(terminal: RawFd, termios: &libc::termios) -> io::Result<()> {
    // SAFETY: `tcsetattr` reads one `termios` through its third argument.
    // The pointer comes from a reference, so it is non-null, aligned, and
    // points to an initialized value that outlives the call. A closed or
    // invalid descriptor makes the call fail with EBADF.
    let ret = unsafe { libc::tcsetattr(terminal, libc::TCSANOW, std::ptr::from_ref(termios)) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Terminal state saved before booting the VM. libkrun puts the shared
/// TTY into raw mode inside the VM child process; the parent restores
/// from this global after reaping the child.
static SAVED_TERMIOS: Mutex<Option<(RawFd, libc::termios)>> = Mutex::new(None);

/// Restore the terminal to the state captured by [`save_terminal`].
///
/// No-op if nothing was saved. Idempotent: safe to call when the VM
/// child already restored the terminal itself (libkrun's exit observers
/// do this on clean guest shutdown, but not when the child is killed).
pub fn restore_saved_terminal() {
    if let Ok(guard) = SAVED_TERMIOS.lock()
        && let Some((terminal, original)) = &*guard
    {
        // Best effort: this runs on the way out, where there is nothing
        // useful to do about a failure.
        let _ = set_termios(*terminal, original);
    }
}

/// Save the current terminal state for [`restore_saved_terminal`],
/// without modifying the terminal mode. No-op if redan has no terminal
/// or a state was already saved.
pub fn save_terminal() {
    let Some(terminal) = raw_mode_terminal() else {
        return;
    };
    let Ok(current) = get_termios(terminal) else {
        return;
    };
    if let Ok(mut saved) = SAVED_TERMIOS.lock()
        && saved.is_none()
    {
        *saved = Some((terminal, current));
    }
}
