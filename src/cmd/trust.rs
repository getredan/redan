//! Trust gate for working-directory configs, plus `redan trust` / `untrust`.
//!
//! `load_config` is the only blessed way to load a cwd config: it classifies
//! the config and, if it reaches host authority, requires trust (granted via an
//! interactive prompt here or out of band with `redan trust`). `config::discover`
//! is raw and must not be acted on directly.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use redan::config::{self, ConfigSource};
use redan::dirs::Dirs;
use redan::trust::{self, Capability, Decision};

use crate::cmd::Failure;

/// Discover the config and apply the trust gate.
///
/// Returns the `(path, config, source)` to use, or `None` only when there is
/// no config file at all. A project config that is present but needs trust
/// it doesn't have is an error, never a silent fall-through to auto-detect:
/// a `redan.toml` you can see should be used or refused, not quietly
/// replaced by something else.
///
/// `already_allowed` is `None` when no login file goes into the guest, see
/// [`trust::analyze`].
pub(crate) fn load_config(
    already_allowed: Option<&[String]>,
    dirs: &Dirs,
) -> Result<Option<(PathBuf, config::Config, ConfigSource)>, Failure> {
    let Some(config::DiscoveredConfig {
        path,
        content,
        config,
        source,
    }) = config::discover(dirs)?
    else {
        return Ok(None);
    };

    // The user's own config (~/.config/redan/config.toml) is implicitly trusted.
    if source == ConfigSource::User {
        return Ok(Some((path, config, source)));
    }

    let needs_trust =
        !trust::analyze(&config, trust::config_dir(&path), already_allowed).is_empty();
    // Trust counts for every later session, so this shows all hosts, as if
    // the guest gets a login file.
    let caps = trust::analyze(&config, trust::config_dir(&path), Some(&[]));
    let already_trusted = trust::is_trusted(&path, content.as_bytes(), dirs);
    let interactive = redan::terminal::stdin_is_tty();

    match trust::decide(needs_trust, already_trusted, interactive) {
        Decision::Load => Ok(Some((path, config, source))),
        Decision::Prompt => {
            print_capabilities(&path, &caps);
            if confirm("Trust this config and continue?") {
                if let Err(e) = trust::trust(&path, content.as_bytes(), dirs) {
                    eprintln!("warning: could not record trust: {e}");
                }
                Ok(Some((path, config, source)))
            } else {
                Err(Failure::from(format!(
                    "{} left untrusted; not running.",
                    path.display()
                )))
            }
        }
        Decision::Skip => {
            eprintln!(
                "{} needs trust and this is a non-interactive session.",
                path.display()
            );
            print_capabilities(&path, &caps);
            Err(Failure::from(
                "Review it, then run `redan trust` to allow it.",
            ))
        }
    }
}

/// `redan trust [path]`: review what a config grants, then record it as trusted.
pub(crate) fn trust_cmd(path_arg: Option<&str>, dirs: &Dirs) -> Result<(), Failure> {
    let path = resolve_config_path(path_arg);
    let content = read(&path)?;
    let cfg: config::Config = toml::from_str(&content)
        .map_err(|e| Failure::from(format!("error: failed to parse {}: {e}", path.display())))?;

    // Trust counts for every later session, so this shows all hosts, as if
    // the guest gets a login file.
    let caps = trust::analyze(&cfg, trust::config_dir(&path), Some(&[]));
    if caps.is_empty() {
        eprintln!(
            "{} uses only safe settings (no host access).",
            path.display()
        );
    } else {
        print_capabilities(&path, &caps);
    }

    trust::trust(&path, content.as_bytes(), dirs)
        .map_err(|e| Failure::from(format!("error: cannot record trust: {e}")))?;
    eprintln!("trusted {}", path.display());
    Ok(())
}

/// `redan untrust [path]`: remove a config from the trust store.
pub(crate) fn untrust_cmd(path_arg: Option<&str>, dirs: &Dirs) -> Result<(), Failure> {
    let path = resolve_config_path(path_arg);
    trust::untrust(&path, dirs)
        .map_err(|e| Failure::from(format!("error: cannot update trust store: {e}")))?;
    eprintln!("no longer trusting {}", path.display());
    Ok(())
}

fn resolve_config_path(path_arg: Option<&str>) -> PathBuf {
    PathBuf::from(path_arg.unwrap_or("redan.toml"))
}

fn read(path: &Path) -> Result<String, Failure> {
    std::fs::read_to_string(path)
        .map_err(|e| Failure::from(format!("error: cannot read {}: {e}", path.display())))
}

fn print_capabilities(path: &Path, caps: &[Capability]) {
    eprintln!("{} would be allowed to:", path.display());
    for line in describe_all(caps) {
        eprintln!("  - {line}");
    }
}

/// Human-readable summary lines for a capability list. The values come from
/// a config you haven't trusted yet, so control characters and bidi
/// overrides in them are escaped: otherwise a cloned repo's `redan.toml`
/// could rewrite or hide the lines around them right before you answer.
fn describe_all(caps: &[Capability]) -> Vec<String> {
    caps.iter()
        .map(|cap| escape_controls(&describe(cap)))
        .collect()
}

/// `line` with every control character and bidi override written as its
/// Rust escape, like `\u{1b}`.
pub(crate) fn escape_controls(line: &str) -> String {
    let mut escaped = String::with_capacity(line.len());
    for c in line.chars() {
        let bidi = matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        if c.is_control() || bidi {
            escaped.extend(c.escape_default());
        } else {
            escaped.push(c);
        }
    }
    escaped
}

fn describe(cap: &Capability) -> String {
    match cap {
        Capability::Rootfs(p) => {
            format!("use {p} as the guest root  [exposes that host directory to the guest]")
        }
        Capability::AuditLog(p) => format!("write an audit log to host path {p}"),
        Capability::LogFile(p) => format!("write logs to host path {p}"),
        Capability::Forward(s) => {
            format!("forward port {s} to a host-local service  [reachable from the guest]")
        }
        Capability::AllowAllHosts => {
            "let the guest reach any host  [turns off the network allowlist]".to_string()
        }
        Capability::LoginFileHosts(hosts) => {
            format!(
                "let the guest reach {}  [could receive your agent's login file]",
                hosts.join(", ")
            )
        }
        Capability::EnvSecret { name, var } => {
            format!("read host env var ${var} (secret {name})  [reads your shell environment]")
        }
        Capability::StoredSecret { name, credential } => {
            format!(
                "read your stored credential {credential} (secret {name})  [from `redan login`]"
            )
        }
        Capability::VaultSecret { name, reference } => {
            format!("fetch {reference} from Vault (secret {name})  [uses your Vault token]")
        }
        Capability::OutOfTreeMount { source, target, .. } => {
            format!("mount {source} -> {target}  [path OUTSIDE the project directory]")
        }
    }
}

fn confirm(question: &str) -> bool {
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    if std::io::stdin().read_line(&mut answer).is_err() {
        return false;
    }
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cloned repo's `redan.toml` can put terminal escapes or bidi
    /// overrides in a path, and the prompt prints it right before you
    /// answer y/N.
    #[test]
    fn describe_escapes_control_characters_from_the_config() {
        let caps = vec![Capability::LogFile("/tmp/x\u{1b}[2K\r\u{202e}".into())];

        assert_eq!(
            describe_all(&caps),
            [r"write logs to host path /tmp/x\u{1b}[2K\r\u{202e}"]
        );
    }

    #[test]
    fn describe_flags_dangerous_capabilities() {
        let caps = vec![
            Capability::EnvSecret {
                name: "K".into(),
                var: "AWS_SECRET".into(),
            },
            Capability::OutOfTreeMount {
                name: "m".into(),
                source: "/home/u/.ssh".into(),
                target: "/ssh".into(),
            },
        ];
        let lines = describe_all(&caps);
        assert!(lines[0].contains("AWS_SECRET"));
        assert!(lines[0].contains("shell environment"));
        assert!(lines[1].contains("/home/u/.ssh"));
        assert!(lines[1].contains("OUTSIDE"));
    }
}
