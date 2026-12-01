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
    name.len() <= 253
        && name.split('.').all(is_label)
        && !name
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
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
    !suffix.is_empty()
        && dot > 0
        && name.as_bytes().get(dot) == Some(&b'.')
        && name
            .get(dot + 1..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

/// Whether the allowlist entry `entry` stays inside the pattern `ceiling`:
/// the same entry, a host `ceiling` matches, or a narrower `*.` pattern.
#[must_use]
pub fn covers(ceiling: &str, entry: &str) -> bool {
    ceiling.eq_ignore_ascii_case(entry)
        || (ceiling.starts_with("*.")
            && matches(ceiling, entry.strip_prefix("*.").unwrap_or(entry)))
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
}
