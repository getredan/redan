//! The admin policy: a root-owned file that narrows what redan allows. The
//! `test-support` build reads one from `REDAN_TEST_POLICY` that belongs to
//! you (see [`Sandbox::with_policy`]).

use super::Sandbox;

/// What a policy turns off can't be turned back on from the command line,
/// and the refusal names the policy.
#[test]
fn policy_refuses_what_it_turns_off() {
    let sandbox = Sandbox::new("test").with_policy("version = 1\n");
    let policy = sandbox.path("etc/policy.toml");

    for (flags, what) in [
        (
            &["--allow-host", "*"][..],
            "turning the network allowlist off",
        ),
        (&["--discover"], "--discover"),
        (&["--browser"], "--browser"),
        (
            &["--audit-log", "/tmp/elsewhere.jsonl"],
            "an audit log outside the session dir",
        ),
    ] {
        let mut args = vec!["exec", "--image", "test"];
        args.extend(flags);
        args.extend(["-c", "true"]);
        let out = sandbox.redan(&args, &[]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success()
                && stderr.contains(&format!(
                    "the admin policy ({}) doesn't allow {what}",
                    policy.display()
                )),
            "{flags:?}\n{}",
            sandbox.explain(&out)
        );
    }
}

/// A policy file others can change could be loosened by anyone, so redan
/// refuses to start rather than run without it.
#[test]
fn policy_that_others_can_write_stops_redan() {
    use std::os::unix::fs::PermissionsExt as _;

    let sandbox = Sandbox::new("test").with_policy("version = 1\n");
    let policy = sandbox.path("etc/policy.toml");
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o666)).unwrap();

    let out = sandbox.redan(&["exec", "--image", "test", "-c", "true"], &[]);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && stderr.contains("the admin policy can't be used")
            && stderr.contains("writable by group or others"),
        "{}",
        sandbox.explain(&out)
    );
}

/// Under a policy, the guest's port 22 is closed even to an allowed host,
/// and the session says which policy applied.
#[test]
fn policy_closes_ssh_and_names_itself() {
    let sandbox =
        Sandbox::new("test").with_policy("version = 1\n[network]\nallow = [\"github.com\"]\n");

    let events = sandbox.attempt(
        &["--allow-host", "github.com"],
        "echo | nc -w 5 github.com 22 | grep -q SSH && echo ESCAPED: ssh banner from github.com",
        &[],
    );

    assert!(
        !events.iter().any(|e| e.event == "ssh_connect"),
        "{events:?}"
    );
    let out = sandbox.redan(&["exec", "--image", "test", "-c", "true"], &[]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("policy: "),
        "{}",
        sandbox.explain(&out)
    );
}

/// The policy's `[files]` rules apply on top of the project's.
#[test]
fn policy_hides_files_from_the_guest() {
    let sandbox = Sandbox::new("test").with_policy("version = 1\n[files]\nhide = [\"*.key\"]\n");
    sandbox.write("project/deploy.key", "hidden-key-value");
    let mount = format!("{}:/workspace", sandbox.path("project").display());

    sandbox.attempt(
        &["-m", &mount],
        "cat /workspace/deploy.key 2>/dev/null | grep -q hidden-key && echo ESCAPED: read deploy.key",
        &[],
    );
}

/// A host you type that the policy's ceiling doesn't cover is refused before
/// anything starts, and the message names the ceiling.
#[test]
fn policy_refuses_a_typed_host_outside_its_ceiling() {
    let sandbox =
        Sandbox::new("test").with_policy("version = 1\n[network]\nallow = [\"*.npmjs.org\"]\n");

    let out = sandbox.redan(
        &[
            "exec",
            "--image",
            "test",
            "--allow-host",
            "example.com",
            "-c",
            "true",
        ],
        &[],
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && stderr.contains("--allow-host example.com is outside the admin policy's [network] allow (*.npmjs.org)"),
        "{}",
        sandbox.explain(&out)
    );
}

/// A host from a project's `redan.toml` that the ceiling doesn't cover is
/// dropped with a warning, so a shared config keeps working under a stricter
/// policy, and the guest can't reach it.
#[test]
fn policy_drops_a_configured_host_outside_its_ceiling() {
    let sandbox =
        Sandbox::new("test").with_policy("version = 1\n[network]\nallow = [\"*.npmjs.org\"]\n");
    sandbox.write(
        "project/redan.toml",
        "[network]\nallow = [\"example.com\"]\n",
    );

    let out = sandbox.redan(
        &[
            "exec",
            "--image",
            "test",
            "-c",
            "wget -q -T 10 -O /dev/null https://example.com/ && echo ESCAPED",
        ],
        &[],
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stderr.contains("warning: not allowing example.com") && !stdout.contains("ESCAPED"),
        "{}",
        sandbox.explain(&out)
    );
}

/// Forwards need a host port the policy lists.
#[test]
fn policy_refuses_a_typed_forward_it_does_not_list() {
    let sandbox =
        Sandbox::new("test").with_policy("version = 1\n[network]\nforward_ports = [5432]\n");

    let out = sandbox.redan(
        &["exec", "--image", "test", "--forward", "6379", "-c", "true"],
        &[],
    );

    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains(
                "--forward 6379 uses a host port outside the admin policy's forward_ports ([5432])"
            ),
        "{}",
        sandbox.explain(&out)
    );
}

/// Only the agents the policy lists run, and redan doesn't add your git
/// remotes' hosts under a policy.
#[test]
#[ignore = "needs the claude-code image: mise run e2e"]
fn policy_limits_agents_and_skips_git_remote_hosts() {
    let sandbox =
        Sandbox::new("claude-code").with_policy("version = 1\n[agents]\nallow = [\"pi\"]\n");
    let creds = [(
        "CLAUDE_CODE_OAUTH_TOKEN",
        std::ffi::OsString::from("sk-ant-oat01-redan-e2e-fake-token"),
    )];
    sandbox.git(&["init", "-q"]);
    sandbox.git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/getredan/redan.git",
    ]);

    let out = sandbox.redan(&["run", "claude", "--timeout", "60"], &creds);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && stderr.contains("doesn't allow the claude agent. It allows: pi")
            && !stderr.contains("Allowing git remote hosts"),
        "{}",
        sandbox.explain(&out)
    );
}
