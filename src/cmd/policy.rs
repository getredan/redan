//! Loading the admin policy ([`redan::policy`]) and applying it to a
//! session before anything runs.

use redan::config::ALLOW_ALL_HOSTS;
use redan::policy::Loaded;

use crate::cmd::exec::LaunchRequest;

/// The policy on this machine, if there is one. Exits if the file is there
/// but fails a check, since running without it would ignore what the admin
/// set.
pub(crate) fn load() -> Option<Loaded> {
    let (path, owner, checked_from) = location();
    redan::policy::load(&path, owner, &checked_from).unwrap_or_else(|e| {
        eprintln!("error: the admin policy can't be used: {e}");
        std::process::exit(1);
    })
}

/// Where the policy is and who must own it: root, from `/` down.
#[cfg(not(feature = "test-support"))]
fn location() -> (std::path::PathBuf, u32, std::path::PathBuf) {
    (
        redan::policy::POLICY_PATH.into(),
        0,
        std::path::PathBuf::from("/"),
    )
}

/// Where the policy is and who must own it. `test-support` builds take a
/// policy from `REDAN_TEST_POLICY`, owned by you, with only its own
/// directory checked, so the end-to-end tests can use one.
#[cfg(feature = "test-support")]
fn location() -> (std::path::PathBuf, u32, std::path::PathBuf) {
    let Some(path) = std::env::var_os("REDAN_TEST_POLICY").map(std::path::PathBuf::from) else {
        return (
            redan::policy::POLICY_PATH.into(),
            0,
            std::path::PathBuf::from("/"),
        );
    };
    // SAFETY: getuid(2) takes no arguments and always succeeds.
    let uid = unsafe { libc::getuid() };
    let dir = path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("/"))
        .to_path_buf();
    (path, uid, dir)
}

/// Refuse hosts and forwards you typed for this run that the policy's
/// ceiling doesn't cover. The same values from a file or a profile are only
/// dropped with a warning (see [`apply`]), so a shared `redan.toml` keeps
/// working for someone under a stricter policy.
///
/// # Errors
///
/// Returns a message naming the value, the ceiling and the policy.
pub(crate) fn check_typed(
    loaded: &Loaded,
    hosts: &[String],
    forwards: &[String],
) -> Result<(), String> {
    let network = &loaded.policy.network;
    if let Some(host) = hosts
        .iter()
        .find(|host| *host != ALLOW_ALL_HOSTS && !network.covers(host))
    {
        return Err(format!(
            "--allow-host {host} is outside the admin policy's [network] allow ({}) in {}",
            network.allow.join(", "),
            loaded.path.display()
        ));
    }
    if let Some(spec) = forwards.iter().find(|spec| !forward_allowed(loaded, spec)) {
        return Err(format!(
            "--forward {spec} uses a host port outside the admin policy's forward_ports ({:?}) in {}",
            network.forward_ports,
            loaded.path.display()
        ));
    }
    Ok(())
}

/// Whether the forward `spec` reaches a host port the policy lists. A spec
/// that doesn't parse is left for the session to refuse.
fn forward_allowed(loaded: &Loaded, spec: &str) -> bool {
    redan::proxy::parse_forward_spec(spec).map_or(true, |forward| {
        loaded
            .policy
            .network
            .forward_ports
            .contains(&forward.host_port)
    })
}

/// Narrow `request` to what the policy allows. Running it twice changes
/// nothing more, so a detached session's daemon can apply it again.
///
/// # Errors
///
/// Returns a message saying what the policy doesn't allow, for something
/// the request asked for explicitly.
pub(crate) fn apply(loaded: &Loaded, request: &mut LaunchRequest) -> Result<(), String> {
    let refuse = |what: &str| {
        Err(format!(
            "the admin policy ({}) doesn't allow {what}",
            loaded.path.display()
        ))
    };
    if request
        .allow_host_specs
        .iter()
        .any(|h| h == ALLOW_ALL_HOSTS)
    {
        return refuse("turning the network allowlist off with \"*\"");
    }
    if request.discover {
        return refuse("--discover");
    }
    if request.browser {
        return refuse("--browser");
    }
    if !request.stage_files.is_empty() {
        return refuse(
            "copying credential files into the guest. Use the agent's token in an env var \
             instead, like CLAUDE_CODE_OAUTH_TOKEN from `claude setup-token`",
        );
    }
    if let Some(path) = &request.audit_log_path {
        return refuse(&format!(
            "an audit log outside the session dir ({path}). Drop --audit-log or audit_log"
        ));
    }
    match &request.agent {
        Some(agent) if !loaded.policy.agents.allow.contains(agent) => {
            return refuse(&format!(
                "the {agent} agent. It allows: {}",
                loaded.policy.agents.allow.join(", ")
            ));
        }
        _ => {}
    }
    request.forward_specs.retain(|spec| {
        let allowed = forward_allowed(loaded, spec);
        if !allowed {
            eprintln!(
                "warning: not forwarding {spec}: the admin policy's forward_ports don't include it"
            );
        }
        allowed
    });
    request.host_ceiling = Some(loaded.policy.network.clone());
    request.ssh = false;
    let add = |patterns: &mut Vec<String>, from: &[String]| {
        for pattern in from {
            if !patterns.contains(pattern) {
                patterns.push(pattern.clone());
            }
        }
    };
    add(&mut request.hide, &loaded.policy.files.hide);
    add(&mut request.read_only, &loaded.policy.files.read_only);
    Ok(())
}

/// Apply `loaded` to `request`, or exit with the reason.
pub(crate) fn apply_or_exit(loaded: Option<&Loaded>, request: &mut LaunchRequest) {
    let Some(loaded) = loaded else { return };
    if let Err(e) = apply(loaded, request) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

/// The policy's location shown to you, for refusals and the session start.
pub(crate) fn describe(loaded: &Loaded) -> String {
    format!("{} ({})", loaded.path.display(), loaded.hash)
}
