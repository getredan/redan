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
pub(crate) mod trust;

/// Why a subcommand failed, as the line you see. `main` prints it to stderr
/// and exits with status 1, so whatever a handler holds is dropped on the
/// way out, like a mounted filter or a raw terminal.
pub(crate) struct Failure(String);

impl Failure {
    /// Print the message and exit with status 1, for a caller that doesn't
    /// return a `Result` yet.
    pub(crate) fn exit(self) -> ! {
        eprintln!("{self}");
        std::process::exit(1)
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
