//! Loading the admin policy ([`redan::policy`]) and applying it to a
//! session before anything runs.

use std::path::Path;

use redan::config::add_missing;
use redan::dirs::Dirs;
use redan::policy::Loaded;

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
    for host in hosts {
        if host != redan::host::ALL && !network.covers(host) {
            return Err(format!(
                "--allow-host {host} is outside the admin policy's [network] allow ({}) in {}",
                network.allow.join(", "),
                loaded.path.display()
            ));
        }
    }
    for spec in forwards {
        if !forward_allowed(loaded, spec) {
            return Err(format!(
                "--forward {spec} uses a host port outside the admin policy's forward_ports ({:?}) in {}",
                network.forward_ports,
                loaded.path.display()
            ));
        }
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
    let launch = redan::policy::Launch {
        agent: request.agent.as_deref(),
        image_name: request.image_name.as_deref(),
        rootfs: std::path::Path::new(&request.rootfs),
        command: &request.command,
        run_as: request.run_as.as_deref(),
        secret_specs: &request.secret_specs,
        allow_hosts: &request.allow_host_specs,
        discover: request.discover,
        browser: request.browser,
        stages_files: !request.stage_files.is_empty(),
        audit_log: request.audit_log_path.as_deref(),
    };
    redan::policy::check(&loaded.policy, &launch, |image| {
        redan::image::image_path(image, dirs).ok()
    })
    .map_err(|refusal| {
        format!(
            "the admin policy ({}) doesn't allow {refusal}\n       run `redan doctor` to see what it allows",
            loaded.path.display()
        )
    })?;
    // This covers the hosts of secrets too, `plan` put them on the list.
    request.allow_host_specs.retain(|host| {
        let covered = loaded.policy.network.covers(host);
        if !covered {
            eprintln!(
                "warning: not allowing {host}: the admin policy's [network] allow doesn't cover it"
            );
        }
        covered
    });
    request.forward_specs.retain(|spec| {
        let allowed = forward_allowed(loaded, spec);
        if !allowed {
            eprintln!(
                "warning: not forwarding {spec}: the admin policy's forward_ports don't include it"
            );
        }
        allowed
    });
    let cwd = std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .map_err(|e| format!("cannot resolve the current directory: {e}"))?;
    mount_checkout(loaded, request, &cwd, dirs)?;
    request.ssh = false;
    request.deny_git_push = true;
    add_missing(&mut request.hide, &loaded.policy.files.hide);
    add_missing(&mut request.read_only, &loaded.policy.files.read_only);
    Ok(())
}

/// Mount the whole git checkout that `cwd` is in, not only `cwd`, with the
/// `[files]` rules that needs. Refuses a checkout the policy protects, one
/// redan can't reason about, or a mount outside it.
fn mount_checkout(
    loaded: &Loaded,
    request: &mut LaunchRequest,
    cwd: &Path,
    dirs: &Dirs,
) -> Result<(), String> {
    let refuse = |why: String| {
        Err(format!(
            "the admin policy ({}) doesn't allow this project: {why}",
            loaded.path.display()
        ))
    };
    let project = match redan::project::find(cwd, Some(dirs.home())) {
        Ok(project) => project,
        Err(why) => return refuse(why),
    };
    let protected = redan::policy::protected_remotes(&loaded.policy.protected)?;
    for remote in &project.remotes {
        if protected.is_match(remote) {
            return refuse(format!("its remote {remote} is protected"));
        }
    }
    for path in &loaded.policy.protected.paths {
        let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        if project.toplevel.starts_with(&path) || path.starts_with(&project.toplevel) {
            return refuse(format!("{} is protected", path.display()));
        }
    }
    // This stays false when a detached session's daemon applies the policy
    // again, so the rules aren't moved twice.
    let mut widened = false;
    for spec in &mut request.mount_specs {
        let mut mount = redan::spec::MountSpec::parse(spec);
        let source =
            std::fs::canonicalize(&mount.host).unwrap_or_else(|_| mount.host.clone().into());
        if source == cwd {
            mount.host = project.toplevel.display().to_string();
            *spec = mount.to_string();
            widened = project.toplevel != cwd;
        } else if !source.starts_with(&project.toplevel) {
            return refuse(format!(
                "the mount {} is outside {}",
                mount.host,
                project.toplevel.display()
            ));
        }
    }
    if widened {
        let Ok(below) = cwd.strip_prefix(&project.toplevel) else {
            return refuse(format!(
                "{} isn't inside {}",
                cwd.display(),
                project.toplevel.display()
            ));
        };
        widen_files_rules(request, below, &project.toplevel)?;
    }
    Ok(())
}

/// Add the `[files]` rules a mount of the whole checkout at `toplevel` needs.
/// `/secrets` only matches at its top, so your directory `below` it gets a
/// copy of such patterns, and the checkout's own `redan.toml` counts too. The
/// original patterns stay, since they can be meant for another mount.
fn widen_files_rules(
    request: &mut LaunchRequest,
    below: &Path,
    toplevel: &Path,
) -> Result<(), String> {
    for patterns in [&mut request.hide, &mut request.read_only] {
        let copies: Vec<String> = patterns
            .iter()
            .map(|pattern| redan::filter::reanchor(pattern, below))
            .collect();
        add_missing(patterns, &copies);
    }
    let checkout = redan::config::files_rules(&toplevel.join("redan.toml"))?;
    add_missing(&mut request.hide, &checkout.hide);
    add_missing(&mut request.read_only, &checkout.read_only);
    Ok(())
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
                let sources: Vec<&str> = auto.config.secrets.keys().map(String::as_str).collect();
                println!(
                    "[ok]   agent {agent}: credentials from {}",
                    sources.join(", ")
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
    use std::path::PathBuf;

    use super::*;

    /// A checkout with `config` as its `redan.toml` and an empty `web`
    /// directory, and the canonical path to it.
    fn checkout(config: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let toplevel = std::fs::canonicalize(dir.path()).unwrap();
        let git = std::process::Command::new("git")
            .args(["init", "-q"])
            .arg(&toplevel)
            .status()
            .unwrap();
        assert!(git.success());
        std::fs::create_dir(toplevel.join("web")).unwrap();
        std::fs::write(toplevel.join("redan.toml"), config).unwrap();
        (dir, toplevel)
    }

    /// A policy without any rules.
    fn policy() -> Loaded {
        Loaded {
            policy: toml::from_str("version = 1").unwrap(),
            path: "/etc/redan/policy.toml".into(),
            hash: String::new(),
        }
    }

    fn dirs() -> Dirs {
        Dirs::from_env(|var| (var == "HOME").then(|| "/home/nobody".into())).unwrap()
    }

    /// A request that mounts `source` and hides `hide`.
    fn request(source: &Path, hide: &[&str]) -> LaunchRequest {
        LaunchRequest {
            mount_specs: vec![format!("{}:/workspace", source.display())],
            hide: hide.iter().map(ToString::to_string).collect(),
            ..LaunchRequest::default()
        }
    }

    #[test]
    fn a_subdirectory_gets_its_own_rules_and_the_checkouts() {
        let (_dir, toplevel) = checkout("[files]\nhide = [\"/top\"]\nread_only = [\"docs/api\"]\n");
        let cwd = toplevel.join("web");
        let mut request = request(&cwd, &["/secrets", ".env"]);

        mount_checkout(&policy(), &mut request, &cwd, &dirs()).unwrap();

        assert_eq!(
            request.mount_specs,
            [format!("{}:/workspace", toplevel.display())]
        );
        assert_eq!(request.hide, ["/secrets", ".env", "/web/secrets", "/top"]);
        assert_eq!(request.read_only, ["docs/api"]);
    }

    /// A detached session's daemon applies the policy again.
    #[test]
    fn mounting_the_checkout_twice_adds_nothing_more() {
        let (_dir, toplevel) = checkout("");
        let cwd = toplevel.join("web");
        let mut request = request(&cwd, &["/secrets"]);

        mount_checkout(&policy(), &mut request, &cwd, &dirs()).unwrap();
        mount_checkout(&policy(), &mut request, &cwd, &dirs()).unwrap();

        assert_eq!(request.hide, ["/secrets", "/web/secrets"]);
    }

    #[test]
    fn rules_stay_as_they_are_when_your_directory_is_not_mounted() {
        let (_dir, toplevel) = checkout("[files]\nhide = [\"/top\"]\n");
        let cwd = toplevel.join("web");
        let mut request = request(&toplevel, &["/secrets"]);

        mount_checkout(&policy(), &mut request, &cwd, &dirs()).unwrap();

        assert_eq!(request.hide, ["/secrets"]);
    }

    #[test]
    fn a_checkout_config_with_unusable_rules_is_refused() {
        let (_dir, toplevel) = checkout("[files]\nhide = [\"a[\"]\n");
        let cwd = toplevel.join("web");
        let mut request = request(&cwd, &[]);

        let error = mount_checkout(&policy(), &mut request, &cwd, &dirs()).unwrap_err();

        assert!(
            error.contains("redan.toml: [files] has an invalid pattern"),
            "{error}"
        );
    }
}
