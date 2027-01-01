//! Hostnames and allowlist patterns.
//!
//! The guest reaches every host by name: redan's DNS hands out per-host
//! addresses and the proxy goes by the TLS SNI, so an allowlist entry is
//! always a hostname or a `*.domain` pattern, never an IP address. The CLI,
//! `redan.toml`, the admin policy and the proxy all check names with these
//! functions, so they agree on what a name is.

/// The allowlist entry that turns the allowlist off.
pub const ALL: &str = "*";

/// Whether `name` is a DNS hostname without a trailing dot.
///
/// Labels are letters, digits, hyphens and underscores, and none is empty. TLS
/// names never have an underscore, but the SSH relay resolves names like
/// `git_box.lan`. The last label can't be all digits, since no top-level
/// domain is, and that's what an IPv4 address like `10.0.0.5` looks like.
#[must_use]
pub fn is_name(name: &str) -> bool {
    let is_label = |label: &str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if name.len() > 253 || !name.split('.').all(is_label) {
        return false;
    }
    let tld = name.rsplit_once('.').map_or(name, |(_, tld)| tld);
    !tld.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `entry` is a hostname or a `*.example.com` pattern, the two forms
/// [`matches`] takes.
#[must_use]
pub fn is_pattern(entry: &str) -> bool {
    is_name(entry.strip_prefix("*.").unwrap_or(entry))
}

/// Whether `name` matches the allowlist pattern `pattern`, ignoring case.
///
/// A hostname matches only itself. `*.example.com` matches any name with at
/// least one label in front of `example.com`, so `api.example.com` and
/// `a.b.example.com` but not `example.com`.
#[must_use]
pub fn matches(pattern: &str, name: &str) -> bool {
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return pattern.eq_ignore_ascii_case(name);
    };
    // The byte before the suffix has to be a dot, with a label in front of
    // it. An empty suffix would match every name ending in a dot.
    let Some(dot) = name.len().checked_sub(suffix.len() + 1) else {
        return false;
    };
    if suffix.is_empty() || dot == 0 || name.as_bytes().get(dot) != Some(&b'.') {
        return false;
    }
    let Some(tail) = name.get(dot + 1..) else {
        return false;
    };
    tail.eq_ignore_ascii_case(suffix)
}

/// Whether the allowlist entry `entry` stays inside the pattern `ceiling`:
/// the same entry, a host `ceiling` matches, or a narrower `*.` pattern.
#[must_use]
pub fn covers(ceiling: &str, entry: &str) -> bool {
    if ceiling.eq_ignore_ascii_case(entry) {
        return true;
    }
    if !ceiling.starts_with("*.") {
        return false;
    }
    let name = entry.strip_prefix("*.").unwrap_or(entry);
    matches(ceiling, name)
}

/// Whether one of the patterns in `allowed` [`covers`] the entry `entry`.
#[must_use]
pub fn any_covers(allowed: &[String], entry: &str) -> bool {
    allowed.iter().any(|ceiling| covers(ceiling, entry))
}

/// Why `entry` can't go on the allowlist, or `None` if it can.
///
/// Only [`ALL`] turns the allowlist off, and `trust::analyze` gates that one.
/// Anything else that isn't a hostname or `*.domain` pattern either never
/// matches or, like "*.", matches more than it says.
#[must_use]
pub fn entry_error(entry: &str) -> Option<String> {
    if entry == ALL || is_pattern(entry) {
        return None;
    }
    if entry.parse::<std::net::IpAddr>().is_ok() {
        return Some(format!(
            "{entry:?} is an IP address, which never matches: the guest reaches every host by \
             name through redan, so allow the host's name instead"
        ));
    }
    Some(format!(
        "--allow-host and [network] allow take a hostname or a *.domain pattern, got {entry:?}"
    ))
}

/// `entry` if it can go on the allowlist, for parsing `--allow-host`.
///
/// # Errors
///
/// Returns [`entry_error`]'s message when it can't.
pub fn parse_entry(entry: &str) -> Result<String, String> {
    match entry_error(entry) {
        Some(e) => Err(e),
        None => Ok(entry.to_string()),
    }
}

/// Deserialize `[network] allow`, refusing an entry [`entry_error`] refuses,
/// so a config that can't run fails to load before you're asked to trust it.
///
/// # Errors
///
/// Returns the deserializer's error, or [`entry_error`]'s message.
pub fn deserialize_entries<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let entries: Vec<String> = serde::Deserialize::deserialize(deserializer)?;
    for entry in &entries {
        if let Some(e) = entry_error(entry) {
            return Err(serde::de::Error::custom(e));
        }
    }
    Ok(entries)
}

/// Who put an entry on the allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// You or redan: the command line, your own config, an agent profile.
    Named,
    /// The project you're in: its `redan.toml`, Claude Code's settings in
    /// it, its git remotes. You haven't reviewed these.
    Project,
}

/// The hosts a session may reach.
#[derive(Debug, Clone)]
pub enum Allowlist {
    /// Any host, and none of them on a private address.
    All,
    /// Hosts matching one of these patterns.
    Only(Vec<(String, Origin)>),
}

impl Allowlist {
    /// The patterns `hosts` (all hosts for `None`), each [`Origin::Named`]
    /// when it's in `named` and [`Origin::Project`] otherwise.
    #[must_use]
    pub fn new(hosts: Option<Vec<String>>, named: &[String]) -> Self {
        let Some(hosts) = hosts else {
            return Self::All;
        };
        let mut entries = Vec::new();
        for pattern in hosts {
            let origin = if named.iter().any(|n| n.eq_ignore_ascii_case(&pattern)) {
                Origin::Named
            } else {
                Origin::Project
            };
            entries.push((pattern, origin));
        }
        Self::Only(entries)
    }

    /// Whether the guest may connect to `name`.
    #[must_use]
    pub fn allows(&self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only(entries) => entries.iter().any(|(pattern, _)| matches(pattern, name)),
        }
    }

    /// Whether `name` may resolve to a private, loopback or link-local
    /// address. Only an entry you or redan named allows that, so a cloned
    /// project can't point the guest at your machine or your network.
    #[must_use]
    pub fn reaches_private(&self, name: &str) -> bool {
        match self {
            Self::All => false,
            Self::Only(entries) => entries
                .iter()
                .any(|(pattern, origin)| *origin == Origin::Named && matches(pattern, name)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hostname_matches_itself_in_any_case() {
        assert!(matches("api.example.com", "api.example.com"));
        assert!(matches("api.example.com", "API.EXAMPLE.COM"));
        assert!(!matches("api.example.com", "other.example.com"));
    }

    #[test]
    fn a_wildcard_matches_subdomains_in_any_case() {
        assert!(matches("*.example.com", "api.example.com"));
        assert!(matches("*.example.com", "foo.bar.example.com"));
        assert!(matches("*.example.com", "API.EXAMPLE.COM"));
        assert!(matches("*.EXAMPLE.COM", "api.example.com"));
    }

    #[test]
    fn a_wildcard_needs_a_label_in_front_of_its_domain() {
        for name in [
            "example.com",
            ".example.com",
            "api.evil.com",
            "example.com.evil.com",
            "evilexample.com",
        ] {
            assert!(!matches("*.example.com", name), "{name:?}");
        }
    }

    #[test]
    fn a_wildcard_with_an_empty_domain_matches_nothing() {
        assert!(!matches("*.", "evil.com."));
        assert!(!matches("*.", "localhost."));
    }

    #[test]
    fn a_ceiling_covers_hosts_and_narrower_patterns_under_it() {
        for entry in ["github.com", "GitHub.com"] {
            assert!(covers("github.com", entry), "{entry}");
        }
        for entry in [
            "api.npmjs.org",
            "*.npmjs.org",
            "*.registry.npmjs.org",
            "*.NPMJS.org",
        ] {
            assert!(covers("*.npmjs.org", entry), "{entry}");
        }
        for entry in ["npmjs.org", "evil.org", "*.org", "api.github.com"] {
            assert!(!covers("*.npmjs.org", entry), "{entry}");
        }
        assert!(!covers("github.com", "*.github.com"));
    }

    /// The guest reaches every host by name, through fake addresses from
    /// redan's DNS, so an IP address never matches. No top-level domain is
    /// all digits, so that's what tells one apart.
    #[test]
    fn ip_addresses_are_not_names() {
        for name in ["10.0.0.5", "127.0.0.1", "example.123", "::1"] {
            assert!(!is_name(name), "{name:?}");
            assert!(!is_pattern(name), "{name:?}");
        }
        assert!(!is_pattern("*.0.0.5"));
        assert!(is_name("1password.com"));
        assert!(is_name("123.example.com"));
    }

    #[test]
    fn names_have_no_wildcards_or_empty_labels() {
        assert!(is_name("github.com"));
        assert!(is_name("localhost"));
        assert!(is_name("git_box.lan"));
        for name in [
            "",
            "*",
            "*.github.com",
            "github.com.",
            ".github.com",
            "git..hub.com",
        ] {
            assert!(!is_name(name), "{name:?}");
        }
    }

    #[test]
    fn patterns_are_hostnames_or_subdomain_wildcards() {
        for entry in [
            "github.com",
            "api.github.com",
            "gitlab-ci.internal",
            "*.npmjs.org",
        ] {
            assert!(is_pattern(entry), "{entry}");
        }
        for entry in [
            "",
            "*",
            "*.",
            "*.*.com",
            "*.com.",
            "localhost:3000",
            "https://github.com",
            "github.com/org",
            "git hub.com",
        ] {
            assert!(!is_pattern(entry), "{entry:?}");
        }
    }

    #[test]
    fn entry_error_explains_ip_addresses() {
        for entry in ["10.0.0.5", "::1"] {
            let error = entry_error(entry).unwrap();
            assert!(
                error.contains("is an IP address, which never matches"),
                "{error}"
            );
        }
        assert_eq!(
            entry_error("https://github.com").as_deref(),
            Some(
                r#"--allow-host and [network] allow take a hostname or a *.domain pattern, got "https://github.com""#
            )
        );
        for entry in ["github.com", "*.npmjs.org", "*"] {
            assert_eq!(entry_error(entry), None, "{entry}");
        }
    }

    #[test]
    fn only_named_entries_reach_private_addresses() {
        let allowlist = Allowlist::new(
            Some(vec![
                "git.corp.lan".into(),
                "*.Internal".into(),
                "evil.example".into(),
            ]),
            &[
                "GIT.corp.lan".into(),
                "*.internal".into(),
                "notlisted.lan".into(),
            ],
        );

        for name in ["git.corp.lan", "ci.internal", "evil.example"] {
            assert!(allowlist.allows(name), "{name}");
        }
        assert!(!allowlist.allows("notlisted.lan"));
        assert!(allowlist.reaches_private("git.corp.lan"));
        assert!(allowlist.reaches_private("ci.internal"));
        assert!(!allowlist.reaches_private("evil.example"));
        assert!(!allowlist.reaches_private("notlisted.lan"));
    }

    #[test]
    fn allow_all_never_reaches_private_addresses() {
        let allowlist = Allowlist::new(None, &["git.corp.lan".into()]);

        assert!(allowlist.allows("git.corp.lan"));
        assert!(!allowlist.reaches_private("git.corp.lan"));
    }
}
