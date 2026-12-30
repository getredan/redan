pub(crate) mod daemon;
pub(crate) mod doctor;
pub(crate) mod exec;
pub(crate) mod filter;
pub(crate) mod image;
pub(crate) mod init;
pub(crate) mod launch;
pub(crate) mod login;
pub(crate) mod logs;
pub(crate) mod policy;
pub(crate) mod session;
pub(crate) mod signals;
pub(crate) mod trust;

/// Why a subcommand failed, as the line you see. `main` prints it to stderr
/// and exits with status 1, so whatever a handler holds is dropped on the
/// way out, like a mounted filter. The terminal isn't restored yet when a
/// session fails after boot, see
/// <https://github.com/getredan/redan/issues/146>.
#[derive(Debug)]
pub(crate) struct Failure(String);

impl Failure {
    /// A failure whose explanation the handler already printed.
    pub(crate) const fn reported() -> Self {
        Self(String::new())
    }

    /// Print the message, unless there is none.
    pub(crate) fn print(&self) {
        if !self.0.is_empty() {
            eprintln!("{}", self.0);
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self(message)
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        Self(message.to_string())
    }
}
