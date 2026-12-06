//! What you pass with `--secret`, `--mount` and `--forward`.
//!
//! `redan.toml` writes its `[secrets]` and `[mount]` in the same forms, so a
//! session parses every spec here, whichever way it came in.

use std::str::FromStr;

use zeroize::Zeroizing;

use crate::provider::SecretRef;

/// Where a mount goes in the guest when its spec doesn't say.
pub const DEFAULT_GUEST_MOUNT: &str = "/workspace";

/// The guest ports the proxy uses itself, so a forward can't take them.
const RESERVED_PORTS: &[u16] = &[22, 53, 80, 443];

/// A `--secret` spec: `ENV_VAR=value:host1,host2`. The value can be any
/// [`SecretRef`] and can contain colons, so the last `:` starts the hosts.
pub struct SecretSpec {
    /// The guest environment variable that gets the placeholder.
    pub env: String,
    /// The value or where to read it, see [`SecretSpec::reference`].
    value: Zeroizing<String>,
    /// The hosts the value may be sent to.
    pub hosts: Vec<String>,
}

impl SecretSpec {
    /// Where the value comes from.
    #[must_use]
    pub fn reference(&self) -> SecretRef<'_> {
        SecretRef::parse(&self.value)
    }
}

impl FromStr for SecretSpec {
    type Err = String;

    fn from_str(spec: &str) -> Result<Self, Self::Err> {
        let (name_value, hosts) = spec
            .rsplit_once(':')
            .ok_or("expected ENV_VAR=value:hosts")?;
        let (env, value) = name_value.split_once('=').ok_or("expected ENV_VAR=value")?;
        if env.is_empty() || value.is_empty() || hosts.is_empty() {
            return Err("empty env name, value, or hosts".into());
        }
        if env.len() > 256 {
            return Err("env name too long (max 256 bytes)".into());
        }
        // The message doesn't repeat the name: in a spec that's missing it,
        // what comes before the `=` is part of the value.
        if !is_env_name(env) {
            return Err(
                "env names are letters, digits and underscores, and don't start with a digit"
                    .into(),
            );
        }
        let hosts: Vec<String> = hosts
            .split(',')
            .map(|host| host.trim().to_string())
            .collect();
        // Injection matches the TLS SNI exactly, so a pattern or anything else
        // that isn't a hostname would never get the value. The message doesn't
        // repeat the host: in a spec that's missing its hosts, what follows
        // the last `:` is part of the value.
        for host in &hosts {
            if !crate::host::is_name(host) {
                return Err("secret hosts are exact hostnames, like api.github.com".into());
            }
        }
        Ok(Self {
            env: env.to_string(),
            value: Zeroizing::new(value.to_string()),
            hosts,
        })
    }
}

/// The env var name a `--secret` spec starts with, if it's a valid one.
/// Error messages name a spec by this alone, since any other part of it
/// can be the value.
#[must_use]
pub fn secret_env_name(spec: &str) -> Option<&str> {
    let (env, _) = spec.split_once('=')?;
    is_env_name(env).then_some(env)
}

/// Whether `env` can name an environment variable: letters, digits and
/// underscores, not starting with a digit, at most 256 bytes.
fn is_env_name(env: &str) -> bool {
    !env.is_empty()
        && env.len() <= 256
        && !env.starts_with(|c: char| c.is_ascii_digit())
        && env.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The value can be the secret itself, so it isn't printed.
impl std::fmt::Debug for SecretSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretSpec")
            .field("env", &self.env)
            .field("value", &self.reference())
            .field("hosts", &self.hosts)
            .finish()
    }
}

/// A `--mount` spec: `host[:guest][:ro]`, where the guest path defaults to
/// [`DEFAULT_GUEST_MOUNT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSpec {
    pub host: String,
    pub guest: String,
    pub read_only: bool,
}

impl MountSpec {
    /// Read `spec`. Every string is a mount, the host path is checked when
    /// the session starts.
    #[must_use]
    pub fn parse(spec: &str) -> Self {
        let (base, read_only) = spec
            .strip_suffix(":ro")
            .map_or((spec, false), |base| (base, true));
        let (host, guest) = match base.split_once(':') {
            Some((host, guest)) if !guest.is_empty() => (host, guest),
            _ => (base, DEFAULT_GUEST_MOUNT),
        };
        Self {
            host: host.to_string(),
            guest: guest.to_string(),
            read_only,
        }
    }
}

impl std::fmt::Display for MountSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.host, self.guest)?;
        if self.read_only {
            f.write_str(":ro")?;
        }
        Ok(())
    }
}

/// A `--forward` spec: `port`, or `guest_port:host_port`. The guest connects
/// to the gateway on `guest_port` and redan relays to `127.0.0.1:host_port`,
/// so the guest can't pick where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardSpec {
    pub guest_port: u16,
    pub host_port: u16,
}

impl FromStr for ForwardSpec {
    type Err = String;

    /// Refuses port 0 on either side and the proxy's own guest ports (22, 53,
    /// 80, 443).
    fn from_str(spec: &str) -> Result<Self, Self::Err> {
        let (guest, host) = spec.split_once(':').unwrap_or((spec, spec));
        let guest_port: u16 = guest
            .parse()
            .map_err(|_| format!("invalid guest port: {guest}"))?;
        let host_port: u16 = host
            .parse()
            .map_err(|_| format!("invalid host port: {host}"))?;
        if guest_port == 0 {
            return Err("guest port cannot be 0".into());
        }
        if host_port == 0 {
            return Err("host port cannot be 0".into());
        }
        if RESERVED_PORTS.contains(&guest_port) {
            return Err(format!(
                "guest port {guest_port} is reserved (used by redan internally)"
            ));
        }
        Ok(Self {
            guest_port,
            host_port,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_spec_splits_at_the_last_colon() {
        let spec: SecretSpec = "DB_URL=postgres://user:pass@host:5432:db.example.com"
            .parse()
            .unwrap();

        assert_eq!(spec.env, "DB_URL");
        assert_eq!(
            spec.reference(),
            SecretRef::Literal("postgres://user:pass@host:5432")
        );
        assert_eq!(spec.hosts, ["db.example.com"]);
    }

    #[test]
    fn a_secret_spec_takes_only_exact_hostnames() {
        for spec in [
            "KEY=v:*.npmjs.org",
            "KEY=v:https://api.github.com",
            "KEY=v:api.github.com,",
            "KEY=v:1.2.3.4",
        ] {
            assert_eq!(
                spec.parse::<SecretSpec>().unwrap_err(),
                "secret hosts are exact hostnames, like api.github.com",
                "{spec}"
            );
        }
    }

    /// A spec that's missing its hosts splits at the last `:` inside the
    /// value, so the error must not repeat what came after it.
    #[test]
    fn a_secret_spec_error_does_not_repeat_the_value() {
        let err = "DB=postgres://user:pass@db"
            .parse::<SecretSpec>()
            .unwrap_err();

        assert!(!err.contains("pass"), "{err}");
    }

    #[test]
    fn a_secret_spec_error_does_not_repeat_a_bad_env_name() {
        let err = "postgres://user:hunter2=x:api.github.com"
            .parse::<SecretSpec>()
            .unwrap_err();

        assert!(!err.contains("hunter2"), "{err}");
    }

    #[test]
    fn a_secret_env_name_is_only_given_when_it_is_valid() {
        for (spec, name) in [
            ("TOKEN=v:api.github.com", Some("TOKEN")),
            ("DB=postgres://user:hunter2@db", Some("DB")),
            ("postgres://user:hunter2=x:api.github.com", None),
            ("ghp_token:api.github.com", None),
            ("=v:api.github.com", None),
        ] {
            assert_eq!(secret_env_name(spec), name, "{spec}");
        }
    }

    #[test]
    fn a_secret_spec_trims_its_hosts() {
        let spec: SecretSpec = "KEY=env://KEY:api.github.com, registry.npmjs.org"
            .parse()
            .unwrap();

        assert_eq!(spec.reference(), SecretRef::Env("KEY"));
        assert_eq!(spec.hosts, ["api.github.com", "registry.npmjs.org"]);
    }

    #[test]
    fn a_secret_spec_needs_a_name_a_value_and_hosts() {
        for (spec, error) in [
            ("KEY", "expected ENV_VAR=value:hosts"),
            ("KEY:host.com", "expected ENV_VAR=value"),
            ("=value:host.com", "empty env name, value, or hosts"),
            ("KEY=:host.com", "empty env name, value, or hosts"),
            ("KEY=value:", "empty env name, value, or hosts"),
        ] {
            assert_eq!(spec.parse::<SecretSpec>().unwrap_err(), error, "{spec}");
        }
        let long = format!("{}=v:h", "K".repeat(257));
        assert_eq!(
            long.parse::<SecretSpec>().unwrap_err(),
            "env name too long (max 256 bytes)"
        );
    }

    /// The name ends up in the guest's environment and in log lines, so a
    /// newline in it could add a variable or a fake log line.
    #[test]
    fn a_secret_spec_name_is_an_env_var_name() {
        for name in ["A\nB", "A B", "1KEY", "KEY-NAME"] {
            let err = format!("{name}=v:h").parse::<SecretSpec>().unwrap_err();
            assert!(err.starts_with("env names are"), "{name:?}: {err}");
        }
        for name in ["KEY", "_key", "Key_2"] {
            assert!(
                format!("{name}=v:h").parse::<SecretSpec>().is_ok(),
                "{name}"
            );
        }
    }

    #[test]
    fn a_secret_spec_does_not_debug_print_its_value() {
        let spec: SecretSpec = "TOKEN=ghp_real:api.github.com".parse().unwrap();

        assert!(!format!("{spec:?}").contains("ghp_real"));
    }

    #[test]
    fn a_mount_spec_defaults_to_the_workspace() {
        for (spec, host, guest, read_only) in [
            ("/src", "/src", "/workspace", false),
            ("/src:ro", "/src", "/workspace", true),
            ("/src:/code", "/src", "/code", false),
            ("/src:/code:ro", "/src", "/code", true),
        ] {
            let mount = MountSpec::parse(spec);
            assert_eq!(
                mount,
                MountSpec {
                    host: host.into(),
                    guest: guest.into(),
                    read_only,
                },
                "{spec}"
            );
            assert_eq!(MountSpec::parse(&mount.to_string()), mount, "{spec}");
        }
    }

    #[test]
    fn a_forward_spec_takes_one_or_two_ports() {
        assert_eq!(
            "9222".parse(),
            Ok(ForwardSpec {
                guest_port: 9222,
                host_port: 9222,
            })
        );
        assert_eq!(
            "8080:3000".parse(),
            Ok(ForwardSpec {
                guest_port: 8080,
                host_port: 3000,
            })
        );
    }

    #[test]
    fn a_forward_spec_refuses_reserved_zero_and_invalid_ports() {
        for spec in [
            "22", "53", "80:8080", "443", "0:8080", "8080:0", "abc", "9222:abc", "99999",
        ] {
            assert!(spec.parse::<ForwardSpec>().is_err(), "{spec}");
        }
    }
}
