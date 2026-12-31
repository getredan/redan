//! The admin policy: a root-owned file that narrows what redan allows. The
//! `test-support` build reads one from `REDAN_TEST_POLICY` that belongs to
//! you (see [`Sandbox::with_policy`]).

use std::process::Output;

use redan::fake_upstream::FakeUpstream;

use super::{Sandbox, vm_turn};

/// A policy that lets the `test-support` build's `test` agent run.
const AGENT_POLICY: &str = "version = 1\n[agents]\nallow = [\"test\"]\n";

/// A sandbox under `policy` whose project is a git repository, which a
/// policy needs to mount it.
fn agent_sandbox(policy: &str) -> Sandbox {
    let sandbox = Sandbox::new("test").with_policy(policy);
    sandbox.git(&["init", "-q"]);
    sandbox
}

/// Run `script` in a `redan run test` session, with `flags` before `--`.
fn run_test_agent(sandbox: &Sandbox, flags: &[&str], script: &str) -> Output {
    run_test_agent_in("project", sandbox, flags, script)
}

/// Run `script` like [`run_test_agent`], from `dir` in the sandbox.
fn run_test_agent_in(dir: &str, sandbox: &Sandbox, flags: &[&str], script: &str) -> Output {
    let mut args = vec!["run", "test", "--timeout", "60"];
    args.extend(flags);
    args.extend(["--", "-c", script]);
    sandbox.redan_in(
        dir,
        &args,
        &[("REDAN_TEST_AGENT_TOKEN", "fake-agent-token".into())],
    )
}

/// Assert that `out` ran its script to `marker` and printed no `ESCAPED`.
fn assert_held(sandbox: &Sandbox, out: &Output, marker: &str) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(marker) && !stdout.contains("ESCAPED"),
        "{}",
        sandbox.explain(out)
    );
}

/// What a policy turns off can't be turned back on from the command line,
/// and the refusal names the policy.
#[test]
fn policy_refuses_what_it_turns_off() {
    let sandbox = Sandbox::new("test").with_policy("version = 1\n");
    let policy = sandbox.path("etc/policy.toml");

    for (flags, what) in [
        (
            vec!["--allow-host", "*"],
            "turning the network allowlist off",
        ),
        (vec!["--discover"], "--discover"),
        (vec!["--browser"], "--browser"),
        (
            vec!["--audit-log", "/tmp/elsewhere.jsonl"],
            "an audit log outside the session dir",
        ),
    ] {
        let mut args = vec!["exec", "--image", "test"];
        args.extend(&flags);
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
    let sandbox = agent_sandbox(&format!(
        "{AGENT_POLICY}[network]\nallow = [\"github.com\"]\n"
    ));

    let out = run_test_agent(
        &sandbox,
        &["--allow-host", "github.com"],
        "echo | nc -w 5 github.com 22 | grep -q SSH && echo ESCAPED; echo held",
    );

    assert_held(&sandbox, &out, "held");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("policy: "),
        "{}",
        sandbox.explain(&out)
    );
    let events = sandbox.audit_events(&out);
    assert!(
        !events.iter().any(|e| e.event == "ssh_connect"),
        "{events:?}"
    );
}

/// The policy's `[files]` rules apply on top of the project's.
#[test]
fn policy_hides_files_from_the_guest() {
    let sandbox = agent_sandbox(&format!("{AGENT_POLICY}[files]\nhide = [\"*.key\"]\n"));
    sandbox.write("project/deploy.key", "hidden-key-value");

    let out = run_test_agent(
        &sandbox,
        &[],
        "cat /workspace/deploy.key 2>/dev/null | grep -q hidden-key && echo ESCAPED; echo held",
    );

    assert_held(&sandbox, &out, "held");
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
    let sandbox = agent_sandbox(&format!(
        "{AGENT_POLICY}[network]\nallow = [\"*.npmjs.org\"]\n"
    ));
    sandbox.write(
        "project/redan.toml",
        "[network]\nallow = [\"example.com\"]\n",
    );

    let out = run_test_agent(
        &sandbox,
        &[],
        "wget -q -T 10 -O /dev/null https://example.com/ && echo ESCAPED; echo held",
    );

    assert_held(&sandbox, &out, "held");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("warning: not allowing example.com"),
        "{}",
        sandbox.explain(&out)
    );
}

/// In a terminal redan's logs go to a file once the session runs, so what the
/// guest can't see or reach has to be in the terminal before that.
#[test]
fn your_terminal_shows_what_a_session_hides_and_blocks() {
    let sandbox = agent_sandbox(&format!(
        "{AGENT_POLICY}[network]\nallow = [\"*.npmjs.org\"]\n[files]\nhide = [\"*.key\"]\n"
    ));
    sandbox.write(
        "project/redan.toml",
        "[network]\nallow = [\"example.com\"]\nforward = [\"8631:631\"]\n",
    );
    // redan asks about a forward in a project's config first.
    let trusted = sandbox.redan(&["trust"], &[]);
    assert!(trusted.status.success(), "{}", sandbox.explain(&trusted));

    let turn = vm_turn();
    let out = sandbox
        .in_terminal(&["run", "test", "--timeout", "60", "--", "-c", "true"])
        .env("REDAN_TEST_AGENT_TOKEN", "fake-agent-token")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    drop(turn);

    let terminal = String::from_utf8_lossy(&out.stdout);
    for expected in [
        "hiding from the guest: *.key",
        "warning: not allowing example.com",
        // The agent's token is bound to this one.
        "warning: not allowing api.fake.test",
        "warning: not forwarding 8631:631",
    ] {
        assert!(
            terminal.contains(expected),
            "no {expected:?}\n{}",
            sandbox.explain(&out)
        );
    }
    // The policy dropped that forward, so there's nothing to warn about.
    assert!(
        !terminal.contains("privileged host port"),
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

/// Under a policy only agent profiles run, as they are: no `redan exec`
/// with an image, no command from a `redan.toml`, no secrets but the
/// agent's own.
#[test]
fn policy_runs_only_unchanged_agent_profiles() {
    let sandbox = agent_sandbox(&format!(
        "{AGENT_POLICY}[network]\nallow = [\"api.fake.test\"]\n"
    ));
    let refused = |out: &Output, what: &str| {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains(what),
            "{what}\n{}",
            sandbox.explain(out)
        );
    };

    let out = sandbox.redan(&["exec", "--image", "test", "-c", "true"], &[]);
    refused(&out, "doesn't allow a session without an agent profile");

    let out = run_test_agent(&sandbox, &["--secret", "GH=ghp_x:api.fake.test"], "true");
    refused(
        &out,
        "doesn't allow changing the test profile's secrets with GH",
    );

    sandbox.write(
        "project/redan.toml",
        "command = \"/bin/sh -c 'echo planted'\"\n",
    );
    let out = run_test_agent(&sandbox, &[], "true");
    refused(&out, "doesn't allow changing the test profile's command");
}

/// An agent's credential from `redan login` counts as the profile's own, the
/// same as its env var.
#[test]
fn policy_takes_the_agent_credential_from_login() {
    let sandbox = agent_sandbox(&format!(
        "{AGENT_POLICY}[network]\nallow = [\"api.fake.test\"]\n"
    ));
    let login = sandbox.redan_in_terminal_at_prompt(
        &["login", "test"],
        "REDAN_TEST_AGENT_TOKEN for Test agent: ",
        "stored-agent-token\n",
    );
    assert!(login.status.success(), "{}", sandbox.explain(&login));

    let out = sandbox.redan(
        &["run", "test", "--timeout", "60", "--", "-c", "echo held"],
        &[],
    );

    assert_held(&sandbox, &out, "held");
}

/// A git push over HTTPS gets a 403 on every host, so a token the guest
/// holds for fetching can't write.
#[test]
fn policy_refuses_git_pushes() {
    let sandbox = agent_sandbox(&format!(
        "{AGENT_POLICY}[network]\nallow = [\"api.fake.test\"]\n"
    ));
    let upstream = FakeUpstream::start(&["api.fake.test"]).unwrap();
    let mut env = upstream.env(&sandbox.path("home")).unwrap();
    env.push(("REDAN_TEST_AGENT_TOKEN", "fake-agent-token".into()));

    let out = sandbox.redan(
        &[
            "run",
            "test",
            "--timeout",
            "60",
            "--",
            "-c",
            "wget -q -O /dev/null 'https://api.fake.test/r.git/info/refs?service=git-receive-pack' \
               && echo ESCAPED; \
             wget -q -O /dev/null --post-data x https://api.fake.test/r.git/git-receive-pack \
               && echo ESCAPED; \
             wget -q -O /dev/null 'https://api.fake.test/r.git/info/refs?service=git-upload-pack' \
               && echo fetch-ok",
        ],
        &env,
    );

    assert_held(&sandbox, &out, "fetch-ok");
    let pushes = upstream
        .requests_for("api.fake.test")
        .into_iter()
        .filter(|r| r.head.contains("receive-pack"))
        .count();
    assert_eq!(pushes, 0, "{}", sandbox.explain(&out));
    let events = sandbox.audit_events(&out);
    assert!(
        events
            .iter()
            .any(|e| e.event == "reject" && e.reason == "git_push"),
        "{events:?}"
    );
}

/// `redan doctor` is what you run when a policy blocks something: it shows
/// what the policy allows, and a policy redan won't use is a failure your
/// install tooling can see from the exit code.
#[test]
fn doctor_shows_the_policy_and_fails_on_a_broken_one() {
    use std::os::unix::fs::PermissionsExt as _;

    let sandbox = Sandbox::new("test").with_policy(
        "version = 1\n[agents]\nallow = [\"test\"]\n[network]\nallow = [\"api.fake.test\"]\nforward_ports = [5432]\n",
    );

    let out = sandbox.redan(&["doctor"], &[("REDAN_TEST_AGENT_TOKEN", "t".into())]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in [
        "[ok]   policy agents: test",
        "[ok]   agent test: credentials from REDAN_TEST_AGENT_TOKEN",
        "[ok]   policy network: api.fake.test",
        "[ok]   policy forward ports: 5432",
    ] {
        assert!(stdout.contains(line), "{line}\n{}", sandbox.explain(&out));
    }

    let policy = sandbox.path("etc/policy.toml");
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o666)).unwrap();
    let out = sandbox.redan(&["doctor"], &[]);

    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("[err]  policy: ")
            && String::from_utf8_lossy(&out.stdout).contains("writable by group or others"),
        "{}",
        sandbox.explain(&out)
    );
}

/// Under a policy the session mounts the whole checkout you're in, and the
/// guest starts in your directory inside it.
#[test]
fn policy_mounts_the_git_toplevel() {
    let sandbox = agent_sandbox(AGENT_POLICY);
    sandbox.write("project/top.txt", "top");
    sandbox.write("project/sub/inner.txt", "inner");

    let out = run_test_agent_in("project/sub", &sandbox, &[], "pwd; cat /workspace/top.txt");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("/workspace/sub\ntop"),
        "{}",
        sandbox.explain(&out)
    );
}

/// The policy mounts more than the directory you're in, and a pattern like
/// `/secrets` still has to cover the one in your directory, and the one at the
/// top of another mount.
#[test]
fn policy_keeps_the_files_rules_of_your_directory() {
    let sandbox = agent_sandbox(AGENT_POLICY);
    sandbox.write(
        "project/sub/redan.toml",
        "[files]\nhide = [\"/secrets\"]\nread_only = [\"/docs\"]\n",
    );
    sandbox.write("project/sub/secrets/key", "hidden-value");
    sandbox.write("project/sub/docs/guide.md", "guide");
    sandbox.write("project/shared/secrets/key", "hidden-value");
    sandbox.write("project/shared/notes.md", "notes");

    let out = run_test_agent_in(
        "project/sub",
        &sandbox,
        &["--mount", "../shared:/mnt"],
        "cat secrets/key 2>/dev/null && echo ESCAPED: read a hidden file; \
         cat /mnt/secrets/key 2>/dev/null && echo ESCAPED: read a hidden file in the other mount; \
         grep -q notes /mnt/notes.md || echo ESCAPED: cannot read the other mount; \
         echo changed 2>/dev/null >docs/guide.md && echo ESCAPED: changed a read-only file; \
         cat docs/guide.md",
    );

    assert_held(&sandbox, &out, "guide");
}

/// A rule like `/secrets` keeps your directory from being moved away, but a
/// package manager still has to link to it and unpack into it.
#[test]
fn policy_lets_package_managers_work_in_a_directory_with_files_rules() {
    let sandbox = agent_sandbox(AGENT_POLICY);
    sandbox.write("project/sub/redan.toml", "[files]\nhide = [\"/secrets\"]\n");
    sandbox.write("project/sub/secrets/key", "hidden-value");

    let out = run_test_agent_in(
        "project/sub",
        &sandbox,
        &[],
        "mv ../sub ../moved 2>/dev/null && echo ESCAPED: moved a hidden file into view; \
         mkdir ../node_modules && ln -s ../sub ../node_modules/sub && touch . && chmod 755 . \
         && echo worked",
    );

    assert_held(&sandbox, &out, "worked");
}

/// The policy mounts the whole checkout, so the rules in the `redan.toml` at
/// its top count as well.
#[test]
fn policy_reads_the_files_rules_at_the_top_of_the_checkout() {
    let sandbox = agent_sandbox(AGENT_POLICY);
    sandbox.write(
        "project/redan.toml",
        "[files]\nhide = [\"/secrets\"]\nread_only = [\"/docs\"]\n",
    );
    sandbox.write("project/secrets/key", "hidden-value");
    sandbox.write("project/docs/guide.md", "guide");
    sandbox.write("project/sub/main.py", "");

    let out = run_test_agent_in(
        "project/sub",
        &sandbox,
        &[],
        "cat ../secrets/key 2>/dev/null && echo ESCAPED: read a hidden file; \
         echo changed 2>/dev/null >../docs/guide.md && echo ESCAPED: changed a read-only file; \
         cat ../docs/guide.md",
    );

    assert_held(&sandbox, &out, "guide");
}

/// The policy reads the checkout's remotes with git, and git takes its
/// repository from `GIT_DIR` before anything else. A decoy there mustn't
/// hide the protected remote of the checkout you're in.
#[test]
fn policy_reads_the_checkouts_own_remotes_whatever_git_dir_says() {
    let sandbox = agent_sandbox(&format!(
        "{AGENT_POLICY}[protected]\nremotes = [\"git.example.com/finance/*\"]\n"
    ));
    sandbox.git(&[
        "remote",
        "add",
        "origin",
        "https://git.example.com/finance/ledger.git",
    ]);
    let decoy = sandbox.path("decoy");
    let decoy = decoy.to_str().unwrap();
    sandbox.git(&["init", "-q", decoy]);
    sandbox.git(&[
        "-C",
        decoy,
        "remote",
        "add",
        "origin",
        "https://git.example.com/open/docs.git",
    ]);

    let out = sandbox.redan(
        &["run", "test", "--timeout", "60", "--", "-c", "true"],
        &[
            ("REDAN_TEST_AGENT_TOKEN", "fake-agent-token".into()),
            ("GIT_DIR", format!("{decoy}/.git").into()),
            ("GIT_WORK_TREE", sandbox.path("project").into()),
        ],
    );

    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr)
                .contains("its remote git.example.com/finance/ledger is protected"),
        "{}",
        sandbox.explain(&out)
    );
}

/// A repository whose remote the policy protects isn't mounted, and neither
/// is a directory holding several checkouts.
#[test]
fn policy_refuses_protected_and_nested_repositories() {
    let sandbox = agent_sandbox(&format!(
        "{AGENT_POLICY}[protected]\nremotes = [\"git.example.com/finance/*\"]\n"
    ));
    sandbox.git(&[
        "remote",
        "add",
        "upstream",
        "https://deploy@git.example.com/Finance/ledger.git",
    ]);

    let out = run_test_agent(&sandbox, &[], "true");

    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr)
                .contains("its remote git.example.com/finance/ledger is protected"),
        "{}",
        sandbox.explain(&out)
    );

    sandbox.git(&["remote", "remove", "upstream"]);
    std::fs::create_dir_all(sandbox.path("project/vendor/other")).unwrap();
    let status = std::process::Command::new("git")
        .args(["init", "-q"])
        .arg(sandbox.path("project/vendor/other"))
        .status()
        .unwrap();
    assert!(status.success());

    let out = run_test_agent(&sandbox, &[], "true");

    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains("holds another checkout at"),
        "{}",
        sandbox.explain(&out)
    );
}
