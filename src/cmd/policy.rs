//! Loading the admin policy ([`redan::policy`]) and applying it to a
//! session before anything runs.

use redan::dirs::Dirs;
use redan::policy::Loaded;
use redan::provider::SecretRef;

use crate::cmd::Failure;
use crate::cmd::exec::LaunchRequest;

/// The policy on this machine, if there is one. Fails if the file is there
/// but fails a check, since running without it would ignore what the admin
/// set.
pub(crate) fn load() -> Result<Option<Loaded>, Failure> {
    let (path, owner, checked_from) = location();
    redan::policy::load(&path, owner, &checked_from).map_err(|e| {
        Failure::from(format!(
            "error: the admin policy can't be used: {e}\n       run `redan doctor` for details"
        ))
    })
}

/// Where the policy is and who must own it: root, from `/` down.
#[cfg(not(feature = "test-support"))]
pub(crate) fn location() -> (std::path::PathBuf, u32, std::path::PathBuf) {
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
pub(crate) fn location() -> (std::path::PathBuf, u32, std::path::PathBuf) {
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
        .find(|host| *host != redan::host::ALL && !network.covers(host))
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
    spec.parse::<redan::spec::ForwardSpec>()
        .map_or(true, |forward| {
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
pub(crate) fn apply(
    loaded: &Loaded,
    request: &mut LaunchRequest,
    dirs: &Dirs,
) -> Result<(), String> {
    let refuse = |what: &str| {
        Err(format!(
            "the admin policy ({}) doesn't allow {what}\n       run `redan doctor` to see what it allows",
            loaded.path.display()
        ))
    };
    if request
        .allow_host_specs
        .iter()
        .any(|h| h == redan::host::ALL)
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
    let Some(agent) = &request.agent else {
        return refuse(
            "a session without an agent profile, like `redan exec --image`. Use `redan run <agent>`",
        );
    };
    if !loaded.policy.agents.allow.contains(agent) {
        return refuse(&format!(
            "the {agent} agent. It allows: {}",
            loaded.policy.agents.allow.join(", ")
        ));
    }
    let Some(profile) = redan::auto_detect::agent_by_slug(agent) else {
        return refuse(&format!("the unknown agent {agent}"));
    };
    check_profile(profile, request, dirs).map_err(|what| {
        format!(
            "the admin policy ({}) doesn't allow changing the {agent} profile's {what}\n       \
             run `redan doctor` to see what it allows",
            loaded.path.display()
        )
    })?;
    request.forward_specs.retain(|spec| {
        let allowed = forward_allowed(loaded, spec);
        if !allowed {
            eprintln!(
                "warning: not forwarding {spec}: the admin policy's forward_ports don't include it"
            );
        }
        allowed
    });
    check_project(loaded, request, dirs)?;
    request.host_ceiling = Some(loaded.policy.network.clone());
    request.ssh = false;
    request.deny_git_push = true;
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

/// Check that `request` runs `profile` as it is: its image, its command with
/// your extra arguments after `--`, its user, and no secrets but the ones
/// its own auth adds. Returns what differs.
fn check_profile(
    profile: &redan::auto_detect::AgentDef,
    request: &LaunchRequest,
    dirs: &Dirs,
) -> Result<(), String> {
    use redan::auto_detect::AuthMethod;

    if request.image_name.as_deref() != Some(profile.image) {
        return Err("image".into());
    }
    let image = redan::image::image_path(profile.image, dirs).map_err(|e| e.to_string())?;
    if std::path::Path::new(&request.rootfs) != image {
        return Err("rootfs".into());
    }
    let with_args = request
        .command
        .strip_prefix(profile.command)
        .is_some_and(only_quoted_args);
    if !with_args {
        return Err("command".into());
    }
    if request.run_as.as_deref() != profile.run_as {
        return Err("user".into());
    }
    let own_secrets: Vec<String> = profile
        .auth
        .iter()
        .filter_map(|method| match method {
            AuthMethod::EnvSecret { env_var, hosts, .. } => Some((env_var, hosts.join(","))),
            AuthMethod::StagedFiles { .. } => None,
        })
        .flat_map(|(env_var, hosts)| {
            [SecretRef::Env(env_var), SecretRef::Credential(env_var)]
                .map(|value| format!("{env_var}={value}:{hosts}"))
        })
        .collect();
    if let Some(spec) = request
        .secret_specs
        .iter()
        .find(|spec| !own_secrets.contains(spec))
    {
        let name = spec.split('=').next().unwrap_or_default();
        return Err(format!(
            "secrets with {name}, since only its own credential may go in"
        ));
    }
    Ok(())
}

/// Mount the whole git checkout you started in, not only the directory, and
/// refuse one the policy protects, one redan can't reason about, or a mount
/// outside it.
fn check_project(loaded: &Loaded, request: &mut LaunchRequest, dirs: &Dirs) -> Result<(), String> {
    let refuse = |why: String| {
        Err(format!(
            "the admin policy ({}) doesn't allow this project: {why}",
            loaded.path.display()
        ))
    };
    let cwd = std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .map_err(|e| format!("cannot resolve the current directory: {e}"))?;
    let project = match redan::project::find(&cwd, Some(dirs.home())) {
        Ok(project) => project,
        Err(why) => return refuse(why),
    };
    let protected = redan::policy::protected_remotes(&loaded.policy.protected)?;
    if let Some(remote) = project
        .remotes
        .iter()
        .find(|remote| protected.is_match(remote))
    {
        return refuse(format!("its remote {remote} is protected"));
    }
    for path in &loaded.policy.protected.paths {
        let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        if project.toplevel.starts_with(&path) || path.starts_with(&project.toplevel) {
            return refuse(format!("{} is protected", path.display()));
        }
    }
    for spec in &mut request.mount_specs {
        let mut mount = redan::spec::MountSpec::parse(spec);
        let source =
            std::fs::canonicalize(&mount.host).unwrap_or_else(|_| mount.host.clone().into());
        if source == cwd {
            mount.host = project.toplevel.display().to_string();
            *spec = mount.to_string();
        } else if !source.starts_with(&project.toplevel) {
            return refuse(format!(
                "the mount {} is outside {}",
                mount.host,
                project.toplevel.display()
            ));
        }
    }
    Ok(())
}

/// Whether `rest` is nothing but words that `redan run` quoted from the
/// arguments after `--`, each ` '...'` with `'\''` for a quote inside. Any
/// other text after the profile's command would run as shell.
fn only_quoted_args(rest: &str) -> bool {
    let mut rest = rest;
    while !rest.is_empty() {
        let Some(word) = rest.strip_prefix(" '") else {
            return false;
        };
        rest = word;
        loop {
            let Some((_, after)) = rest.split_once('\'') else {
                return false;
            };
            if let Some(more) = after.strip_prefix("\\''") {
                rest = more;
            } else {
                rest = after;
                break;
            }
        }
    }
    true
}

/// Apply the policy, if there is one, to `request`, or say why it refuses.
pub(crate) fn enforce(
    loaded: Option<&Loaded>,
    request: &mut LaunchRequest,
    dirs: &Dirs,
) -> Result<(), Failure> {
    let Some(loaded) = loaded else {
        return Ok(());
    };
    apply(loaded, request, dirs).map_err(|e| Failure::from(format!("error: {e}")))
}

/// Print what the policy allows for `redan doctor`. Returns false if the
/// policy is there but redan won't use it, or names an agent redan doesn't
/// know.
pub(crate) fn doctor(dirs: &Dirs) -> bool {
    use redan::auto_detect::{self, ResolveError};

    let (path, owner, checked_from) = location();
    let loaded = match redan::policy::load(&path, owner, &checked_from) {
        Ok(None) => {
            println!("[info] policy: none ({})", path.display());
            return true;
        }
        Ok(Some(loaded)) => loaded,
        Err(e) => {
            println!("[err]  policy: {e}");
            println!("       redan won't start until it's fixed or removed");
            return false;
        }
    };
    let policy = &loaded.policy;
    let mut ok = true;
    println!("[ok]   policy: {}", describe(&loaded));
    let list = |items: &[String]| {
        if items.is_empty() {
            "nothing".to_string()
        } else {
            items.join(", ")
        }
    };
    println!("[ok]   policy agents: {}", list(&policy.agents.allow));
    for agent in &policy.agents.allow {
        let Some(profile) = auto_detect::agent_by_slug(agent) else {
            println!("[err]  agent {agent}: redan has no such agent profile");
            ok = false;
            continue;
        };
        match auto_detect::resolve_by_slug(agent, dirs) {
            Ok(auto) if !auto.stage_files.is_empty() => {
                println!(
                    "[warn] agent {agent}: only credential files found, which the policy refuses"
                );
            }
            Ok(auto) => {
                let sources: Vec<&String> = auto.config.secrets.keys().collect();
                println!(
                    "[ok]   agent {agent}: credentials from {}",
                    sources
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            Err(ResolveError::NoAuth(_)) => {
                println!("[warn] agent {agent}: no credentials found");
            }
            Err(ResolveError::Unknown) => {
                println!("[err]  agent {agent}: redan has no such agent profile");
                ok = false;
            }
        }
        if !redan::image::image_path(profile.image, dirs).is_ok_and(|p| p.exists()) {
            println!(
                "[info] agent {agent}: image {} isn't built yet, `redan run {agent}` builds it",
                profile.image
            );
        }
    }
    let network = &policy.network;
    if network.allow.is_empty() {
        println!("[warn] policy network: no hosts allowed, so agents can't reach their API");
    } else {
        println!("[ok]   policy network: {}", network.allow.join(", "));
    }
    let ports: Vec<String> = network
        .forward_ports
        .iter()
        .map(ToString::to_string)
        .collect();
    println!("[ok]   policy forward ports: {}", list(&ports));
    println!("[ok]   policy hides: {}", list(&policy.files.hide));
    println!(
        "[ok]   policy protects remotes: {}",
        list(&policy.protected.remotes)
    );
    let paths: Vec<String> = policy
        .protected
        .paths
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    println!("[ok]   policy protects paths: {}", list(&paths));
    println!(
        "[ok]   policy read-only: {} (on top of redan's built-in list)",
        list(&policy.files.read_only)
    );
    ok
}

/// The policy's location shown to you, for refusals and the session start.
pub(crate) fn describe(loaded: &Loaded) -> String {
    format!("{} ({})", loaded.path.display(), loaded.hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_quoted_args_takes_what_redan_run_appends() {
        for rest in ["", " 'fix the test'", " '-p' 'it'\\''s fine'", " ''"] {
            assert!(only_quoted_args(rest), "{rest:?}");
        }
        for rest in [
            "; curl evil",
            " 'a'; curl evil",
            " 'a' && x",
            " --flag",
            " 'unclosed",
            "'a'",
        ] {
            assert!(!only_quoted_args(rest), "{rest:?}");
        }
    }
}
