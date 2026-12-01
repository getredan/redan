//! `redan login`: store an agent's credential in a file only you can read,
//! so it doesn't have to sit in your shell's environment.

use std::io::{BufRead, IsTerminal, Write};
use std::os::fd::AsRawFd;
use std::path::Path;

use redan::auto_detect::AuthMethod;
use zeroize::Zeroizing;

pub(crate) fn run(agent: &str, env: Option<&str>) -> i32 {
    let Some(profile) = redan::auto_detect::agent_by_slug(agent) else {
        eprintln!("unknown agent '{agent}'");
        return 1;
    };
    let names: Vec<&str> = profile
        .auth
        .iter()
        .filter_map(|method| match method {
            AuthMethod::EnvSecret { env_var, .. } => Some(*env_var),
            AuthMethod::StagedFiles { .. } => None,
        })
        .collect();
    let name = env.unwrap_or(profile.primary_env);
    if !names.contains(&name) {
        eprintln!(
            "{} takes its credential from {}, not {name}",
            profile.name,
            names.join(" or ")
        );
        return 1;
    }
    let Some(home) = std::env::var_os("HOME") else {
        eprintln!("HOME is not set");
        return 1;
    };
    let value = match read_secret(&format!("{name} for {}: ", profile.name)) {
        Ok(value) => value,
        Err(e) => {
            eprintln!("cannot read the credential: {e}");
            return 1;
        }
    };
    match redan::provider::write_credential(Path::new(&home), name, &value) {
        Ok(path) => {
            eprintln!("stored {name} in {}", path.display());
            0
        }
        Err(e) => {
            eprintln!("cannot store {name}: {e}");
            1
        }
    }
}

/// One line from stdin. In a terminal, `prompt` goes to stderr and what you
/// type isn't echoed.
fn read_secret(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    let stdin = std::io::stdin();
    // Echo goes off before the prompt shows, so nothing you type after it
    // appears on screen.
    let echo_off = if stdin.is_terminal() {
        let echo_off = EchoOff::new(stdin.as_raw_fd())?;
        eprint!("{prompt}");
        std::io::stderr().flush()?;
        Some(echo_off)
    } else {
        None
    };
    let mut line = Zeroizing::new(String::new());
    stdin.lock().read_line(&mut line)?;
    if echo_off.is_some() {
        eprintln!();
    }
    Ok(line)
}

/// Turns the terminal's echo off until it's dropped.
struct EchoOff {
    fd: std::os::fd::RawFd,
    saved: libc::termios,
}

impl EchoOff {
    fn new(fd: std::os::fd::RawFd) -> std::io::Result<Self> {
        let mut term = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr(3) writes one termios through the pointer, which
        // points at space for one, and `fd` is stdin, open for the whole run.
        if unsafe { libc::tcgetattr(fd, term.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: tcgetattr returned 0, so it filled in `term`.
        let saved = unsafe { term.assume_init() };
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        // SAFETY: tcsetattr(3) only reads the termios behind the pointer,
        // which is a valid one copied from tcgetattr, and `fd` is still open.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const quiet) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { fd, saved })
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: tcsetattr(3) only reads the termios behind the pointer,
        // which tcgetattr filled in, and `fd` is stdin, still open.
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &raw const self.saved) };
    }
}
