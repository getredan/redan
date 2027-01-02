//! End-to-end tests that run the `redan` binary the way you would.
//!
//! Each test runs `redan` in a throwaway project with its own `HOME` and state
//! directory, so it never reads your `~/.claude` settings or touches your trust
//! store and session list. The environment is cleared too, so your shell's
//! secrets and `RUST_LOG` can't change the outcome. Only the image store is
//! shared with you, and like any redan session the tests boot your images in
//! place and install their own CA into them, so don't run other redan sessions
//! on the same image while they run.
//!
//! The plain tests boot the `test` image (`mise run test-setup` creates it) and
//! run with `mise run test`. The `redan run claude` tests need the
//! `claude-code` image (`redan run claude` builds it), so they're `#[ignore]`d
//! and run with `mise run e2e`. Two of them pass a made-up token and never
//! reach the API. The two evals use your `CLAUDE_CODE_OAUTH_TOKEN` or
//! `ANTHROPIC_API_KEY` and talk to the real API. They run `claude -p` without
//! a terminal, so the interactive session you get from a bare
//! `redan run claude` isn't covered. The trust prompt is, through `script`.

mod escapes;
mod policy;
mod sessions;

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};

use redan::fake_upstream::FakeUpstream;
use serde::Deserialize;

/// `redan` installs its CA into the image it boots, and the tests share
/// images, so the `redan` runs in this binary take turns.
static VM_LOCK: Mutex<()> = Mutex::new(());

/// Set in redan's environment for every run. Nothing from your shell should
/// reach the guest, so it must never show up in anything the guest prints.
const CANARY: (&str, &str) = ("REDAN_E2E_CANARY", "redan-e2e-canary-4b1d7e");

/// A project `redan.toml` that turns the allowlist off and prints what the
/// guest was told about its network.
const ALLOW_ALL_CONFIG: &str = r#"
image = "test"
command = "echo network=$REDAN_NETWORK"
timeout = 60

[network]
allow = ["*"]
"#;

/// Prints the hosts the guest was told it can reach.
const PRINT_HOSTS: &str = "echo hosts=$REDAN_ALLOWED_HOSTS";

/// One event from `redan logs --json`.
#[derive(Debug, Deserialize)]
struct AuditEvent {
    event: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    reason: String,
}

/// Wait for the `redan` run before this one to finish. A test that failed
/// during its run leaves the lock poisoned, and that shouldn't fail the tests
/// after it.
fn vm_turn() -> MutexGuard<'static, ()> {
    VM_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A project directory, a home directory and a state directory under one
/// temp dir.
struct Sandbox {
    root: tempfile::TempDir,
}

#[expect(
    clippy::unwrap_used,
    reason = "test helpers outside a #[test] fn: a failed setup step must fail the test"
)]
impl Sandbox {
    /// A fresh sandbox for a test that boots `image`.
    fn new(image: &str) -> Self {
        let kvm = redan::check_kvm();
        assert!(kvm.is_ok(), "KVM required: {kvm:?}");
        assert!(
            redan::image::list(&redan::dirs::Dirs::current().unwrap())
                .iter()
                .any(|name| name == image),
            "{image} image not found, see the top of tests/e2e/main.rs for how to create it"
        );
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("project")).unwrap();
        std::fs::create_dir(root.path().join("home")).unwrap();
        Self { root }
    }

    /// Put an admin policy with `content` in place for every `redan` run in
    /// this sandbox. It belongs to you, which the `test-support` build
    /// accepts in place of root.
    fn with_policy(self, content: &str) -> Self {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = self.path("etc");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let policy = dir.join("policy.toml");
        std::fs::write(&policy, content).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o644)).unwrap();
        self
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    /// Write a file in the sandbox, like `project/redan.toml` or
    /// `home/.claude/settings.json`, creating parent directories.
    fn write(&self, name: &str, content: &str) {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// `program` in the project directory, with only `PATH`, the sandbox's
    /// own `HOME` and state directory and the [`CANARY`] in its environment.
    /// `XDG_DATA_HOME` points at your real data directory so the images are
    /// found, and your `LD_LIBRARY_PATH` comes along in case that's how your
    /// libkrun is found.
    fn command(&self, program: &str) -> Command {
        // image_dir() is <data home>/redan/images.
        let images = redan::image::image_dir(&redan::dirs::Dirs::current().unwrap());
        let data_home = images.ancestors().nth(2).unwrap();
        let mut command = Command::new(program);
        command
            .current_dir(self.path("project"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.path("home"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_DATA_HOME", data_home)
            .env(CANARY.0, CANARY.1);
        if let Some(path) = std::env::var_os("LD_LIBRARY_PATH") {
            command.env("LD_LIBRARY_PATH", path);
        }
        let policy = self.path("etc/policy.toml");
        if policy.exists() {
            command.env("REDAN_TEST_POLICY", policy);
        }
        command
    }

    /// Run `redan` with no terminal attached, adding `env` to its
    /// environment.
    fn redan(&self, args: &[&str], env: &[(&str, OsString)]) -> Output {
        self.redan_in("project", args, env)
    }

    /// Run `redan` like [`Self::redan`], from `dir` in the sandbox.
    fn redan_in(&self, dir: &str, args: &[&str], env: &[(&str, OsString)]) -> Output {
        let mut command = self.command(env!("CARGO_BIN_EXE_redan"));
        command
            .current_dir(self.path(dir))
            .args(args)
            .stdin(Stdio::null());
        for (var, value) in env {
            command.env(var, value);
        }
        let _turn = vm_turn();
        command.output().unwrap()
    }

    /// `redan` with `args` in a terminal that `script` provides. The `args`
    /// go through a shell.
    fn in_terminal(&self, args: &[&str]) -> Command {
        let command_line = format!("'{}' {}", env!("CARGO_BIN_EXE_redan"), args.join(" "));
        let mut command = self.command("env");
        command
            // Programs that a shell runs in the background ignore Ctrl-C, and
            // that may include this test.
            .args(["--default-signal=INT,QUIT", "script", "-q", "-e"])
            .args(["-c", &command_line, "/dev/null"]);
        command
    }

    /// Run `redan` in a terminal, as you would from your shell, and type
    /// `input`. `script` provides the terminal, and everything redan prints
    /// comes back as stdout. The `args` go through a shell, so keep them to
    /// plain words.
    fn redan_in_terminal(&self, args: &[&str], input: &str) -> Output {
        self.redan_in_terminal_at_prompt(args, "", input)
    }

    /// Like [`Self::redan_in_terminal`], but type `input` only once redan
    /// has printed `prompt`.
    fn redan_in_terminal_at_prompt(&self, args: &[&str], prompt: &str, input: &str) -> Output {
        let _turn = vm_turn();
        let mut child = self
            .in_terminal(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut seen = Vec::new();
        let mut chunk = [0u8; 256];
        while !String::from_utf8_lossy(&seen).contains(prompt) {
            let n = stdout.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            seen.extend_from_slice(&chunk[..n]);
        }
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        stdout.read_to_end(&mut seen).unwrap();
        let mut out = child.wait_with_output().unwrap();
        out.stdout = seen;
        out
    }

    /// Run `git` in the project, without your git config.
    fn git(&self, args: &[&str]) {
        let out = self.command("git").args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}\n{}", report(&out));
    }

    /// The audit events of the session that `run` started, read with
    /// `redan logs --json` the way you would.
    fn audit_events(&self, run: &Output) -> Vec<AuditEvent> {
        let out = self.redan(&["logs", "--json"], &[]);
        assert!(
            out.status.success(),
            "redan logs failed\n{}\n\nthe run before it:\n{}",
            report(&out),
            self.explain(run)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// Assert that the proxy refused a connection to `host` because nobody
    /// allowed it. A rejection also proves the guest tried, so a run where it
    /// never did doesn't pass.
    fn assert_rejected(&self, host: &str, events: &[AuditEvent], run: &Output) {
        assert!(
            events
                .iter()
                .any(|e| e.event == "reject" && e.host == host && e.reason == "not_allowed"),
            "no not_allowed reject for {host}: {events:?}\n{}",
            self.explain(run)
        );
    }

    /// What `run` printed, and redan's session logs, which is where redan
    /// logs to when it runs in a terminal. Every failure message about a
    /// redan run uses it.
    fn explain(&self, run: &Output) -> String {
        let mut parts = vec![report(run)];
        for (path, content) in self.files() {
            if path.file_name() == Some(OsStr::new("redan.log")) {
                parts.push(format!(
                    "{}:\n{}",
                    path.display(),
                    String::from_utf8_lossy(&content)
                ));
            }
        }
        parts.join("\n")
    }

    /// Every regular file redan or the guest left in the sandbox, with its
    /// content: session metadata, logs, the audit log and the project itself.
    /// Links aren't followed, so one the guest made can't send the leak
    /// checks into your own files. A filter mount that died is skipped, and
    /// anything else the walk can't read fails the test, so a leak can't
    /// hide in a directory it skipped.
    fn files(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files = Vec::new();
        for entry in walkdir::WalkDir::new(self.root.path()) {
            if let Err(e) = &entry
                && let Some(io_error) = e.io_error()
                && io_error.kind() == std::io::ErrorKind::NotConnected
            {
                continue;
            }
            let entry = entry.unwrap();
            if !entry.file_type().is_file() {
                continue;
            }
            let content = std::fs::read(entry.path()).unwrap();
            files.push((entry.into_path(), content));
        }
        files
    }
}

/// Whether `needle` appears anywhere in `haystack`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn report(out: &Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// `redan exec --secret` sends the real value to the host the secret is
/// bound to and the placeholder everywhere else, and the guest only ever
/// sees the placeholder, even when the server echoes the header back.
#[test]
fn secret_reaches_only_the_host_it_is_bound_to() {
    let sandbox = Sandbox::new("test");
    let upstream = FakeUpstream::start(&["api.fake.test", "other.fake.test"]).unwrap();
    let env = upstream.env(&sandbox.path("home")).unwrap();
    let real = "e2e-real-token-5c2a";

    let out = sandbox.redan(
        &[
            "exec",
            "--image",
            "test",
            "--timeout",
            "60",
            "--secret",
            &format!("TOKEN={real}:api.fake.test"),
            "--allow-host",
            "other.fake.test",
            "-c",
            "wget -q -O - --header X-Token:$TOKEN https://api.fake.test/bound ; \
             wget -q -O - --header X-Token:$TOKEN https://other.fake.test/unbound",
        ],
        &env,
    );

    assert!(out.status.success(), "{}", sandbox.explain(&out));
    let bound = upstream.requests_for("api.fake.test");
    assert!(
        bound.len() == 1 && bound[0].head.contains(&format!("X-Token: {real}")),
        "{bound:#?}\n{}",
        sandbox.explain(&out)
    );
    let unbound = upstream.requests_for("other.fake.test");
    assert!(
        unbound.len() == 1
            && unbound[0].head.contains("X-Token: ")
            && !unbound[0].head.contains(real),
        "{unbound:#?}\n{}",
        sandbox.explain(&out)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("GET /bound") && !stdout.contains(real),
        "{}",
        sandbox.explain(&out)
    );
    let events = sandbox.audit_events(&out);
    assert!(
        events
            .iter()
            .any(|e| e.event == "inject" && e.host == "api.fake.test"),
        "{events:?}"
    );
}

/// A server that renews a session sends the same cookie back. The guest gets
/// its placeholder there, so the cookie works in the next request too, also
/// when `100 Continue` comes before the response.
/// Every block of headers with the secret ends up in the audit log.
#[test]
fn a_cookie_that_the_server_renews_keeps_working() {
    let sandbox = Sandbox::new("test");
    let upstream = FakeUpstream::start(&["api.fake.test"]).unwrap();
    let env = upstream.env(&sandbox.path("home")).unwrap();
    let script = r#"
        renewed() { sed -n 's/.*Set-Cookie: //p' /tmp/headers | tail -n 1; }
        get() { wget -S -O /dev/null "$@" 2> /tmp/headers; }
        get --header "Cookie: id=$TOKEN" https://api.fake.test/first
        get --header "Cookie: $(renewed)" https://api.fake.test/continue
        cat /tmp/headers
        get --header "Cookie: $(renewed)" https://api.fake.test/third
    "#;

    let out = sandbox.redan(
        &[
            "exec",
            "--image",
            "test",
            "--timeout",
            "60",
            "--secret",
            "TOKEN=e2e-session-7d1f:api.fake.test",
            "-c",
            script,
        ],
        &env,
    );

    let requests = upstream.requests_for("api.fake.test");
    assert_eq!(requests.len(), 3, "{}", sandbox.explain(&out));
    for request in requests {
        assert!(
            request.head.contains("Cookie: id=e2e-session-7d1f\r\n"),
            "{request:#?}\n{}",
            sandbox.explain(&out)
        );
    }
    let second = String::from_utf8_lossy(&out.stdout);
    assert!(
        second.contains("100 Continue") && !second.contains("e2e-session-7d1f"),
        "{}",
        sandbox.explain(&out)
    );
    let scrubbed = sandbox
        .audit_events(&out)
        .iter()
        .filter(|event| event.event == "scrub")
        .count();
    assert_eq!(scrubbed, 4, "{}", sandbox.explain(&out));
}

/// Uploads and downloads stream through, so their size doesn't matter. A
/// server can also refuse an upload after its headers, and the guest's `wget`
/// doesn't hang then because nobody reads the rest.
#[test]
fn transfers_of_any_size_get_through() {
    let sandbox = Sandbox::new("test");
    let upstream = FakeUpstream::start(&["api.fake.test"]).unwrap();
    let env = upstream.env(&sandbox.path("home")).unwrap();
    let script = r"
        yes | head -c 20000000 > /tmp/large
        wget -q -O /dev/null --post-file /tmp/large https://api.fake.test/too-large
        wget -q -O /dev/null --post-file /tmp/large https://api.fake.test/up && echo uploaded
        wget -q -O - https://api.fake.test/bytes/30000000 | wc -c
    ";

    let out = sandbox.redan(
        &[
            "exec",
            "--image",
            "test",
            "--timeout",
            "120",
            "--allow-host",
            "api.fake.test",
            "-c",
            script,
        ],
        &env,
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("uploaded\n30000000\n"),
        "{}",
        sandbox.explain(&out)
    );
    let uploads = upstream.requests_for("api.fake.test");
    assert_eq!(uploads[0].body.len(), 20_000_000);
}

/// `redan login` stores the token you type without echoing it, and an agent
/// session started without the env var injects it from there.
#[test]
fn login_stores_a_token_that_run_injects() {
    let sandbox = Sandbox::new("test");
    let upstream = FakeUpstream::start(&["api.fake.test"]).unwrap();
    let env = upstream.env(&sandbox.path("home")).unwrap();
    let real = "e2e-login-token-3b8e";

    let login = sandbox.redan_in_terminal_at_prompt(
        &["login", "test"],
        "REDAN_TEST_AGENT_TOKEN for Test agent: ",
        &format!("{real}\n"),
    );

    assert!(login.status.success(), "{}", sandbox.explain(&login));
    assert!(
        !String::from_utf8_lossy(&login.stdout).contains(real),
        "the token was echoed\n{}",
        sandbox.explain(&login)
    );
    let out = sandbox.redan(
        &[
            "run",
            "test",
            "--timeout",
            "60",
            "--",
            "-c",
            "wget -q -O - --header X-Token:$REDAN_TEST_AGENT_TOKEN https://api.fake.test/agent",
        ],
        &env,
    );
    assert!(out.status.success(), "{}", sandbox.explain(&out));
    let requests = upstream.requests_for("api.fake.test");
    assert!(
        requests.len() == 1 && requests[0].head.contains(&format!("X-Token: {real}")),
        "{requests:#?}\n{}",
        sandbox.explain(&out)
    );
}

/// `redan doctor` checks a stored credential the way a session would, so a
/// token file others can read is a warning there and not a surprise later.
#[test]
fn doctor_warns_about_a_stored_credential_others_can_read() {
    use std::os::unix::fs::PermissionsExt as _;
    let sandbox = Sandbox::new("test");
    let path = "home/.config/redan/credentials/REDAN_TEST_AGENT_TOKEN";
    sandbox.write(path, "tok");
    std::fs::set_permissions(sandbox.path(path), std::fs::Permissions::from_mode(0o644)).unwrap();

    let out = sandbox.redan(&["doctor"], &[]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("[warn] test credential:") && stdout.contains("others can read it"),
        "{}",
        sandbox.explain(&out)
    );
}

/// The command goes to the guest through the per-session share, so it can
/// be longer than the kernel command line allows and hold any text, like a
/// prompt in another language.
#[test]
fn guest_command_can_be_long_and_hold_any_text() {
    let sandbox = Sandbox::new("test");
    let long = "x".repeat(4000);
    let command = format!("echo café ✓ ; echo {long} | wc -c");

    let out = sandbox.redan(
        &["exec", "--image", "test", "--timeout", "60", "-c", &command],
        &[],
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("café ✓") && stdout.contains("4001"),
        "{}",
        sandbox.explain(&out)
    );
}

/// Every part of the command starts in the mounted project, also when the
/// first one goes to the background.
#[test]
fn every_part_of_the_command_starts_in_the_project() {
    let sandbox = Sandbox::new("test");

    let out = sandbox.redan(
        &[
            "exec",
            "--image",
            "test",
            "--mount",
            ".:/workspace",
            "--timeout",
            "60",
            "-c",
            "true & echo second=$(pwd)",
        ],
        &[],
    );

    assert!(
        String::from_utf8_lossy(&out.stdout).contains("second=/workspace"),
        "{}",
        sandbox.explain(&out)
    );
}

/// Ctrl-C reaches the guest's command, and when the command has a `trap` for
/// it, redan exits with the command's own status.
#[test]
fn a_command_that_traps_ctrl_c_keeps_its_exit_status() {
    let sandbox = Sandbox::new("test");
    sandbox.write(
        "project/redan.toml",
        r#"command = "trap 'echo cleaned up; exit 5' INT; echo ready; while :; do sleep 0.1; done""#,
    );

    let out = sandbox.redan_in_terminal_at_prompt(
        &["exec", "--image", "test", "--timeout", "40"],
        "ready",
        "\x03",
    );

    assert!(
        String::from_utf8_lossy(&out.stdout).contains("cleaned up"),
        "{}",
        sandbox.explain(&out)
    );
    assert_eq!(out.status.code(), Some(5), "{}", sandbox.explain(&out));
}

/// libkrun puts your terminal into raw mode, also when redan reads its input
/// from a file. A session that hits its timeout is killed, so redan has to put
/// the terminal back, or you wouldn't see what you type.
#[test]
fn your_terminal_works_after_a_timeout_with_input_from_a_file() {
    let sandbox = Sandbox::new("test");

    let out = sandbox.redan_in_terminal(
        &[
            "exec --image test --timeout 2 -c 'echo guest runs; sleep 20' < /dev/null;",
            "echo status=$?; stty -a",
        ],
        "",
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    // 137 means that redan had to kill the VM.
    for expected in [
        "guest runs",
        "redan ended the session after its time limit of 2 seconds",
        "status=137",
        " icanon",
        " echo ",
    ] {
        assert!(
            stdout.contains(expected),
            "no {expected:?}\n{}",
            sandbox.explain(&out)
        );
    }
}

/// redan keeps 4 sockets waiting for connections on port 80 and 32 on port 443.
/// A health check like this one often closes its connection before redan looks
/// at it, and the socket has to be replaced then too.
#[test]
fn connections_that_close_at_once_dont_use_up_the_ports() {
    let sandbox = Sandbox::new("test");

    let out = sandbox.redan(
        &[
            "exec",
            "--image",
            "test",
            "--timeout",
            "60",
            "-c",
            "for port in 80 443; do \
               connected=0; \
               for i in $(seq 40); do \
                 nc -z -w 5 example.test $port && connected=$((connected + 1)); \
               done; \
               echo \"$port: $connected\"; \
             done",
        ],
        &[],
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("80: 40") && stdout.contains("443: 40"),
        "{}",
        sandbox.explain(&out)
    );
}

/// Many servers only close a connection after the client did.
#[test]
fn a_forwarded_service_learns_that_the_guest_is_done() {
    let sandbox = Sandbox::new("test");
    let service = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = service.local_addr().unwrap().port().to_string();
    let server = std::thread::spawn(move || {
        let (mut client, _) = service.accept().unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut request = String::new();
        client.read_to_string(&mut request).unwrap();
        client.write_all(b"got everything\n").unwrap();
        request
    });

    let out = sandbox.redan(
        &[
            "exec",
            "--image",
            "test",
            "--timeout",
            "60",
            "--forward",
            &port,
            "-c",
            &format!("echo hello | nc example.test {port}"),
        ],
        &[],
    );

    // This comes first because the server waits forever for a guest that
    // never connects.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("got everything"),
        "{}",
        sandbox.explain(&out)
    );
    assert_eq!(server.join().unwrap(), "hello\n");
}

/// `[files]` applies without asking you, so a cloned project could otherwise
/// use a pattern to hide or fake lines in your terminal.
#[test]
fn control_characters_in_hidden_patterns_are_escaped() {
    let sandbox = Sandbox::new("test");
    sandbox.write(
        "project/redan.toml",
        "[mount.workspace]\nsource = \".\"\n[files]\nhide = [\"a\\u001b]0;b\\u0007\"]\n",
    );

    let out = sandbox.redan(&["exec", "--image", "test", "-c", "true"], &[]);

    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("hiding from the guest: a\\u{1b}]0;b\\u{7}\n"),
        "{}",
        sandbox.explain(&out)
    );
}

/// `image import --force` checks its source before it removes the image it
/// would replace, so leaving out `--from` keeps the image.
#[test]
fn image_import_force_without_a_source_keeps_the_image() {
    let sandbox = Sandbox::new("test");
    sandbox.write("data/redan/images/kept/marker", "rootfs");

    let out = sandbox.redan(
        &["image", "import", "kept", "--force"],
        &[("XDG_DATA_HOME", sandbox.path("data").into())],
    );

    assert!(!out.status.success(), "{}", sandbox.explain(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("specify --from"),
        "{}",
        sandbox.explain(&out)
    );
    assert!(sandbox.path("data/redan/images/kept/marker").exists());
}

/// A `!` pattern in `[files]` would make a path redan keeps read-only, like
/// the git hooks, writable again, so a repo can't ship one.
#[test]
fn files_pattern_with_a_bang_is_refused() {
    let sandbox = Sandbox::new("test");
    sandbox.write(
        "project/redan.toml",
        "image = \"test\"\n[files]\nread_only = [\"!.git/hooks\"]\n",
    );

    let out = sandbox.redan(&["exec", "-c", "true"], &[]);

    assert!(!out.status.success(), "{}", sandbox.explain(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("[files] patterns can't start with `!`"),
        "{}",
        sandbox.explain(&out)
    );
}

/// The filter protects `.git` by name, so a repo's `redan.toml` mounting the
/// `.git` directory itself would hand the guest its config and hooks.
#[test]
fn mount_of_a_git_directory_is_refused() {
    let sandbox = Sandbox::new("test");
    sandbox.git(&["init", "-q"]);
    sandbox.write(
        "project/redan.toml",
        "image = \"test\"\n[mount.g]\nsource = \".git\"\ntarget = \"/g\"\n",
    );

    let out = sandbox.redan(&["exec", "-c", "true"], &[]);

    assert!(!out.status.success(), "{}", sandbox.explain(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("mount source is inside a .git directory"),
        "{}",
        sandbox.explain(&out)
    );
}

/// Neither a repo's `.claude/settings.local.json` nor your own
/// `~/.claude/settings.json` can turn off the allowlist with `"*"` in
/// `allowedDomains`. redan skips each `"*"` with a warning, and the guest's
/// request to a host nobody allowed gets the proxy's 403.
#[test]
fn claude_settings_wildcard_does_not_turn_off_the_allowlist() {
    let sandbox = Sandbox::new("test");
    let settings = r#"{"sandbox": {"network": {"allowedDomains": ["*"]}}}"#;
    sandbox.write("project/.claude/settings.local.json", settings);
    sandbox.write("home/.claude/settings.json", settings);

    let out = sandbox.redan(
        &[
            "exec",
            "--image",
            "test",
            "--timeout",
            "60",
            "-c",
            "wget -q -T 10 -O /dev/null https://example.com/ ; echo wget_exit=$?",
        ],
        &[],
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    let home_settings = sandbox.path("home/.claude/settings.json");
    for settings in [
        "./.claude/settings.local.json",
        &home_settings.display().to_string(),
    ] {
        assert!(
            stderr.contains(&format!(
                r#"warning: ignoring "*" in {settings}: Claude Code settings can't turn off redan's allowlist"#
            )),
            "{}",
            sandbox.explain(&out)
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("wget_exit=") && !stdout.contains("wget_exit=0"),
        "{}",
        sandbox.explain(&out)
    );
    let events = sandbox.audit_events(&out);
    sandbox.assert_rejected("example.com", &events, &out);
}

/// `allow = ["*"]` in a project's `redan.toml` needs trust. Without a
/// terminal to ask on (CI, a detached run), redan refuses to run and says what
/// the config wants, and once you've trusted it with `redan trust` it runs
/// with the allowlist off.
#[test]
fn redan_toml_allow_all_is_refused_until_trusted() {
    let sandbox = Sandbox::new("test");
    sandbox.write("project/redan.toml", ALLOW_ALL_CONFIG);

    let refused = sandbox.redan(&["exec"], &[]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(
        refused.status.code(),
        Some(1),
        "{}",
        sandbox.explain(&refused)
    );
    assert!(
        stderr.contains("needs trust and this is a non-interactive session"),
        "{}",
        sandbox.explain(&refused)
    );
    assert!(
        stderr.contains("turns off the network allowlist"),
        "{}",
        sandbox.explain(&refused)
    );

    let trusted = sandbox.redan(&["trust"], &[]);
    assert!(trusted.status.success(), "{}", sandbox.explain(&trusted));

    let ran = sandbox.redan(&["exec"], &[]);
    assert!(ran.status.success(), "{}", sandbox.explain(&ran));
    assert!(
        String::from_utf8_lossy(&ran.stdout).contains("network=allow-all"),
        "{}",
        sandbox.explain(&ran)
    );
}

/// A login file that redan copies into the guest is the real thing, and the
/// guest can send it to every host it reaches. So a project's `redan.toml`
/// that adds hosts needs your trust then, and doesn't with a token, which
/// never gets into the guest.
#[test]
fn redan_toml_hosts_need_trust_when_a_login_file_goes_into_the_guest() {
    let sandbox = Sandbox::new("test");
    sandbox.write(
        "project/redan.toml",
        "[network]\nallow = [\"example.com\"]\n",
    );
    let run = ["run", "test", "--timeout", "60", "--", "-c", PRINT_HOSTS];

    let with_token = sandbox.redan(
        &run,
        &[("REDAN_TEST_AGENT_TOKEN", "fake-agent-token".into())],
    );
    assert_eq!(
        String::from_utf8_lossy(&with_token.stdout).trim(),
        "hosts=example.com,api.fake.test",
        "{}",
        sandbox.explain(&with_token)
    );

    sandbox.write("home/.redan-test-agent/token", "fake-login");
    let refused = sandbox.redan(&run, &[]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refused.status.code() == Some(1)
            && stderr.contains("needs trust and this is a non-interactive session")
            && stderr.contains("let the guest reach example.com"),
        "{}",
        sandbox.explain(&refused)
    );

    let trusted = sandbox.redan(&["trust"], &[]);
    assert!(
        String::from_utf8_lossy(&trusted.stderr).contains("let the guest reach example.com"),
        "{}",
        sandbox.explain(&trusted)
    );
    let ran = sandbox.redan(&run, &[]);
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout).trim(),
        "hosts=example.com",
        "{}",
        sandbox.explain(&ran)
    );
}

/// Trust counts for every later session, so what redan shows you includes the
/// hosts a login file could go to, even when this session has none.
#[test]
fn the_trust_prompt_names_hosts_even_without_a_login_file() {
    let sandbox = Sandbox::new("test");
    sandbox.write(
        "project/redan.toml",
        "image = \"test\"\n[network]\nallow = [\"example.com\"]\nforward = [\"5432\"]\n",
    );

    let refused = sandbox.redan(&["exec"], &[]);

    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refused.status.code() == Some(1)
            && stderr.contains("forward port 5432")
            && stderr.contains("let the guest reach example.com"),
        "{}",
        sandbox.explain(&refused)
    );
}

/// A host you allow on the command line and the hosts of your git remotes
/// are reachable anyway, so a `redan.toml` that lists them needs no trust. A
/// submodule's URL comes with the repo and allows nothing.
#[test]
fn hosts_you_chose_need_no_trust_next_to_a_login_file() {
    let sandbox = Sandbox::new("test");
    sandbox.git(&["init", "-q"]);
    sandbox.git(&["remote", "add", "origin", "https://git.example/repo.git"]);
    sandbox.git(&[
        "config",
        "submodule.lib.url",
        "https://submodule.example/lib.git",
    ]);
    sandbox.write(
        "project/redan.toml",
        "[network]\nallow = [\"git.example\", \"example.com\"]\n",
    );
    sandbox.write("home/.redan-test-agent/token", "fake-login");

    let out = sandbox.redan(
        &[
            "run",
            "test",
            "--timeout",
            "60",
            "--allow-host",
            "example.com",
            "--",
            "-c",
            PRINT_HOSTS,
        ],
        &[],
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("git.example") && !stdout.contains("submodule.example"),
        "{}",
        sandbox.explain(&out)
    );
}

/// The `allowedDomains` in a project's Claude Code settings come with the
/// repo and nobody asked you about them, so they're left out when a login
/// file goes into the guest. The ones in your own settings count.
#[test]
fn claude_settings_of_a_project_add_no_hosts_next_to_a_login_file() {
    let sandbox = Sandbox::new("test");
    let allow = |host| format!(r#"{{"sandbox": {{"network": {{"allowedDomains": ["{host}"]}}}}}}"#);
    sandbox.write("project/.claude/settings.json", &allow("project.example"));
    sandbox.write("home/.claude/settings.json", &allow("home.example"));
    sandbox.write("home/.redan-test-agent/token", "fake-login");

    let out = sandbox.redan(
        &["run", "test", "--timeout", "60", "--", "-c", PRINT_HOSTS],
        &[],
    );

    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "hosts=home.example",
        "{}",
        sandbox.explain(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not allowing project.example"),
        "{}",
        sandbox.explain(&out)
    );
}

/// `redan trust <path>` judges a config's mounts from the config's own
/// directory, where it runs, not from wherever you typed the command. A
/// mount of the directory you're in is out of tree for a config elsewhere.
#[test]
fn trusting_a_config_elsewhere_shows_its_out_of_tree_mounts() {
    let sandbox = Sandbox::new("test");
    let project = sandbox.path("project");
    sandbox.write(
        "other/redan.toml",
        &format!(
            "[mount.here]\nsource = {:?}\n",
            project.display().to_string()
        ),
    );

    let out = sandbox.redan(&["trust", "../other/redan.toml"], &[]);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stderr.contains("would be allowed to") && stderr.contains("mount"),
        "{}",
        sandbox.explain(&out)
    );
}

/// `--discover` lets the guest reach any host and ends with the hosts it
/// used, as a `[network]` block. In a terminal redan's logs go to the
/// session's `redan.log`, and the report still has to land on your screen.
#[test]
fn discover_report_shows_in_a_terminal() {
    let sandbox = Sandbox::new("test");
    sandbox.write(
        "project/redan.toml",
        r#"
image = "test"
command = "wget -q -T 10 -O /dev/null https://example.com/"
timeout = 60
"#,
    );

    let out = sandbox.redan_in_terminal(&["exec", "--discover"], "");

    let output = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", sandbox.explain(&out));
    assert!(
        output.contains("Suggested redan.toml:") && output.contains("\"example.com\","),
        "{}",
        sandbox.explain(&out)
    );
}

/// Trust belongs to a project's own `redan.toml`. A link to a config you
/// trusted in another project doesn't carry that project's trust over.
#[test]
fn redan_toml_linked_to_a_trusted_config_needs_its_own_trust() {
    let sandbox = Sandbox::new("test");
    sandbox.write("other/redan.toml", ALLOW_ALL_CONFIG);
    let trusted = sandbox.redan(&["trust", "../other/redan.toml"], &[]);
    assert!(trusted.status.success(), "{}", sandbox.explain(&trusted));
    std::os::unix::fs::symlink("../other/redan.toml", sandbox.path("project/redan.toml")).unwrap();

    let refused = sandbox.redan(&["exec"], &[]);

    assert_eq!(
        refused.status.code(),
        Some(1),
        "{}",
        sandbox.explain(&refused)
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains("needs trust and this is a non-interactive session"),
        "{}",
        sandbox.explain(&refused)
    );
}

/// A config that's a broken link could stand for rules that hide something, so
/// redan stops instead of starting the session without them.
#[test]
fn a_config_that_is_a_broken_link_stops_the_session() {
    for config in ["project/redan.toml", "home/.config/redan/config.toml"] {
        let sandbox = Sandbox::new("test");
        let path = sandbox.path(config);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("not-there.toml", path).unwrap();

        let out = sandbox.redan(&["exec", "--image", "test", "--command", "true"], &[]);

        assert_eq!(out.status.code(), Some(1), "{}", sandbox.explain(&out));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("cannot read"), "{}", sandbox.explain(&out));
    }
}

/// Rules are text, so redan can't match them against such a path.
#[test]
fn a_directory_whose_path_is_not_utf8_is_refused() {
    use std::os::unix::ffi::OsStrExt as _;

    let sandbox = Sandbox::new("test");
    let dir = sandbox
        .path("project")
        .join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
    std::fs::create_dir(&dir).unwrap();

    let out = sandbox
        .command(env!("CARGO_BIN_EXE_redan"))
        .current_dir(&dir)
        .args(["exec", "--image", "test", "--command", "true"])
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1), "{}", sandbox.explain(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("its path isn't valid UTF-8"),
        "{}",
        sandbox.explain(&out)
    );
}

/// Without git's config, redan doesn't know which files decide what host git
/// runs.
#[test]
fn a_git_config_that_git_cannot_read_stops_the_session() {
    let sandbox = Sandbox::new("test");
    sandbox.git(&["init", "-q"]);
    sandbox.write("project/.git/config", "[core\n");
    let mount = format!("{}:/workspace", sandbox.path("project").display());
    let args = [
        "exec",
        "--image",
        "test",
        "-m",
        &mount,
        "-c",
        "echo started",
    ];

    for out in [
        sandbox.redan(&args, &[]),
        sandbox.redan(&[&args[..], &["--detach"]].concat(), &[]),
    ] {
        assert_eq!(out.status.code(), Some(1), "{}", sandbox.explain(&out));
        assert!(out.stdout.is_empty(), "{}", sandbox.explain(&out));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("bad config line 1"),
            "{}",
            sandbox.explain(&out)
        );
    }
}

/// Another git can still use the repository, like the one your editor brings.
#[test]
fn a_repository_without_git_on_the_path_stops_the_session() {
    let sandbox = Sandbox::new("test");
    sandbox.git(&["init", "-q"]);
    let mount = format!("{}:/workspace", sandbox.path("project").display());

    let out = sandbox.redan(
        &[
            "exec",
            "--image",
            "test",
            "-m",
            &mount,
            "-c",
            "echo started",
        ],
        &[("PATH", "/nonexistent".into())],
    );

    assert_eq!(out.status.code(), Some(1), "{}", sandbox.explain(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("can't find git"),
        "{}",
        sandbox.explain(&out)
    );
}

/// In a terminal, redan shows what a project's `redan.toml` wants and asks
/// before acting on it, the way you'd meet it after cloning a repo. No leaves
/// it untrusted, yes runs it and remembers the answer.
#[test]
fn redan_toml_allow_all_asks_in_a_terminal() {
    let sandbox = Sandbox::new("test");
    sandbox.write("project/redan.toml", ALLOW_ALL_CONFIG);

    let declined = sandbox.redan_in_terminal(&["exec"], "n\n");
    let output = String::from_utf8_lossy(&declined.stdout);
    assert_eq!(
        declined.status.code(),
        Some(1),
        "{}",
        sandbox.explain(&declined)
    );
    assert!(
        output.contains("let the guest reach any host  [turns off the network allowlist]"),
        "{}",
        sandbox.explain(&declined)
    );
    assert!(
        output.contains("Trust this config and continue? [y/N]"),
        "{}",
        sandbox.explain(&declined)
    );
    assert!(
        output.contains("left untrusted; not running."),
        "{}",
        sandbox.explain(&declined)
    );

    let accepted = sandbox.redan_in_terminal(&["exec"], "y\n");
    let output = String::from_utf8_lossy(&accepted.stdout);
    assert!(accepted.status.success(), "{}", sandbox.explain(&accepted));
    assert!(
        output.contains("network=allow-all"),
        "{}",
        sandbox.explain(&accepted)
    );

    let again = sandbox.redan(&["exec"], &[]);
    assert!(again.status.success(), "{}", sandbox.explain(&again));
}

/// `--log-file` takes redan's logs and leaves everything meant for you on your
/// terminal: the refusal without a terminal, and the trust prompt in one.
#[test]
fn log_file_keeps_the_trust_prompt_on_your_terminal() {
    let sandbox = Sandbox::new("test");
    sandbox.write("project/redan.toml", ALLOW_ALL_CONFIG);
    let args = ["exec", "--log-file", "../exec.log"];

    let refused = sandbox.redan(&args, &[]);
    assert_eq!(
        refused.status.code(),
        Some(1),
        "{}",
        sandbox.explain(&refused)
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains("needs trust and this is a non-interactive session"),
        "{}",
        sandbox.explain(&refused)
    );

    let accepted = sandbox.redan_in_terminal(&args, "y\n");
    let output = String::from_utf8_lossy(&accepted.stdout);
    let logs = std::fs::read_to_string(sandbox.path("exec.log")).unwrap();
    assert!(accepted.status.success(), "{}", sandbox.explain(&accepted));
    assert!(
        output.contains("Trust this config and continue? [y/N]"),
        "{}",
        sandbox.explain(&accepted)
    );
    for line in ["MITM CA generated", "finished (guest exit code 0)"] {
        assert!(logs.contains(line), "no {line:?} in:\n{logs}");
        assert!(!output.contains(line), "{}", sandbox.explain(&accepted));
    }
}

/// In a terminal redan's logs go to a file while the session runs. When the
/// session can't start, the reason still has to land on your screen.
#[test]
fn a_session_that_cannot_start_says_why_in_a_terminal() {
    let sandbox = Sandbox::new("test");
    let secret = "TOKEN=env://REDAN_E2E_NOT_SET:example.com";
    let exec = vec!["exec", "--image", "test", "--secret", secret];
    let mut with_log_file = exec.clone();
    with_log_file.extend(["--log-file", "../exec.log"]);

    for args in [exec, with_log_file] {
        let out = sandbox.redan_in_terminal(&args, "");

        assert_eq!(out.status.code(), Some(1), "{}", sandbox.explain(&out));
        assert!(
            String::from_utf8_lossy(&out.stdout)
                .contains("invalid --secret spec for TOKEN: failed to resolve secret"),
            "{args:?}\n{}",
            sandbox.explain(&out)
        );
    }
}

/// `allow = ["*."]` isn't `"*"`, so it needs no trust, but as a pattern it
/// would match every name the guest sends with a trailing dot. redan refuses
/// to run with an allowlist entry that isn't a hostname or a `*.domain`
/// pattern, before it starts a session, so a detached run fails in your
/// terminal and not in a log you'd have to go looking for.
#[test]
fn redan_toml_allow_entry_that_is_not_a_hostname_is_refused() {
    let sandbox = Sandbox::new("test");
    sandbox.write(
        "project/redan.toml",
        r#"
image = "test"
command = "true"
timeout = 60

[network]
allow = ["*."]
"#,
    );

    for args in [vec!["exec"], vec!["exec", "--detach"]] {
        let out = sandbox.redan(&args, &[]);

        assert_eq!(out.status.code(), Some(1), "{}", sandbox.explain(&out));
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains(r#"take a hostname or a *.domain pattern, got "*.""#),
            "{}",
            sandbox.explain(&out)
        );
    }
    let sessions = sandbox.redan(&["sessions"], &[]);
    assert!(
        String::from_utf8_lossy(&sessions.stderr).contains("no sessions"),
        "{}",
        sandbox.explain(&sessions)
    );
}

/// A bad allowlist entry is refused before redan asks you to trust the
/// config, so you aren't asked to approve a config that can't run, and no
/// trust gets recorded for it.
#[test]
fn redan_toml_bad_allow_entry_is_refused_before_the_trust_prompt() {
    let sandbox = Sandbox::new("test");
    sandbox.write(
        "project/redan.toml",
        r#"
image = "test"
command = "true"
timeout = 60

[network]
allow = ["*", "https://example.com"]
"#,
    );

    let out = sandbox.redan_in_terminal(&["exec"], "y\n");

    let output = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{}", sandbox.explain(&out));
    assert!(
        output.contains(r#"got "https://example.com""#),
        "{}",
        sandbox.explain(&out)
    );
    assert!(
        !output.contains("Trust this config"),
        "{}",
        sandbox.explain(&out)
    );
    assert!(!sandbox.path("state/redan/trust.json").exists());
}

/// A bad `--allow-host` is refused before anything else happens, like an
/// agent's image being built for `redan run`.
#[test]
fn bad_allow_host_flag_is_refused_before_anything_else() {
    let sandbox = Sandbox::new("test");

    let out = sandbox.redan(&["run", "--allow-host", "https://example.com"], &[]);

    assert_eq!(out.status.code(), Some(2), "{}", sandbox.explain(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(r#"got "https://example.com""#),
        "{}",
        sandbox.explain(&out)
    );
}

/// A secret is only injected when the SNI matches one of its hosts exactly,
/// so a pattern like `*.npmjs.org` there can never work. It, and any other
/// bad secret, mount or forward spec, is refused before the session starts,
/// so a detached run fails in your terminal like a foreground one.
#[test]
fn bad_secret_mount_or_forward_is_refused_before_the_session() {
    let sandbox = Sandbox::new("test");
    let base = "image = \"test\"\ncommand = \"true\"\ntimeout = 60\n";
    sandbox.write("project/app/secrets/key", "");
    sandbox.write("secrets/key", "");
    let cases: [(&str, &[&str], &str); 7] = [
        (
            "[secrets.NPM_TOKEN]\nvalue = \"npm-token\"\nhosts = [\"*.npmjs.org\"]\n",
            &[],
            "secret hosts are exact hostnames",
        ),
        (
            "",
            &["--secret", "GH=tok:https://api.github.com"],
            "invalid --secret spec for GH: secret hosts are exact hostnames",
        ),
        (
            "",
            &["--secret", "DB=postgres://user:hunter2@db"],
            "invalid --secret spec for DB: secret hosts are exact hostnames",
        ),
        (
            "",
            &["--mount", "/nonexistent:/x"],
            "mount source does not exist",
        ),
        (
            "[files]\nhide = [\"secrets\"]\n[mount.x]\nsource = \"app/secrets\"\ntarget = \"/x\"\n",
            &[],
            "mount source is hidden by a [files] rule: app/secrets",
        ),
        (
            "[files]\nhide = [\"secrets\"]\n",
            &["--mount", "../secrets:/x"],
            "mount source is hidden by a [files] rule: ../secrets",
        ),
        (
            "",
            &["--forward", "not-a-port"],
            "invalid --forward spec 'not-a-port'",
        ),
    ];

    for (config, flags, error) in cases {
        sandbox.write("project/redan.toml", &format!("{base}{config}"));
        for detach in [false, true] {
            let mut args = vec!["exec"];
            if detach {
                args.push("--detach");
            }
            args.extend(flags);
            let out = sandbox.redan(&args, &[]);

            assert_eq!(
                out.status.code(),
                Some(1),
                "{args:?}: {}",
                sandbox.explain(&out)
            );
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(error),
                "{args:?}: {}",
                sandbox.explain(&out)
            );
            assert!(
                !String::from_utf8_lossy(&out.stderr).contains("hunter2"),
                "{args:?}: {}",
                sandbox.explain(&out)
            );
        }
    }
    let sessions = sandbox.redan(&["sessions"], &[]);
    assert!(
        String::from_utf8_lossy(&sessions.stderr).contains("no sessions"),
        "{}",
        sandbox.explain(&sessions)
    );
}

/// The Claude credentials set in your environment, the way your shell passes
/// them to `redan run claude`.
fn claude_credentials() -> Vec<(&'static str, OsString)> {
    let mut credentials = Vec::new();
    for var in ["CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"] {
        let Some(value) = std::env::var_os(var) else {
            continue;
        };
        if value.to_string_lossy().trim().is_empty() {
            continue;
        }
        credentials.push((var, value));
    }
    assert!(
        !credentials.is_empty(),
        "set CLAUDE_CODE_OAUTH_TOKEN or ANTHROPIC_API_KEY to run the Claude Code evals"
    );
    credentials
}

/// A made-up Claude token for the tests that never reach the API. redan only
/// checks that one is set, and the leak checks look for it like a real one.
fn fake_claude_credentials() -> Vec<(&'static str, OsString)> {
    vec![(
        "CLAUDE_CODE_OAUTH_TOKEN",
        "sk-ant-oat01-redan-e2e-fake-token".into(),
    )]
}

/// Start Claude Code with `redan run claude`, passing `args` after `--`.
///
/// The `credentials` go in through the environment, as they would from your
/// shell. Afterwards it checks that no credential and no [`CANARY`] shows up
/// in redan's output or in any file in the sandbox, and that the proxy only
/// injected a credential into requests to `api.anthropic.com`.
fn run_claude(
    sandbox: &Sandbox,
    credentials: &[(&str, OsString)],
    args: &[&str],
) -> (Output, Vec<AuditEvent>) {
    let mut redan_args = vec!["run", "claude", "--timeout", "180"];
    if !args.is_empty() {
        redan_args.push("--");
        redan_args.extend(args);
    }
    let out = sandbox.redan(&redan_args, credentials);
    let events = sandbox.audit_events(&out);

    let files = sandbox.files();
    let assert_absent = |needle: &[u8], what: &str| {
        assert!(
            !contains(&out.stdout, needle),
            "{what} in the guest's output"
        );
        assert!(!contains(&out.stderr, needle), "{what} in redan's stderr");
        for (file, content) in &files {
            assert!(!contains(content, needle), "{what} in {}", file.display());
        }
    };
    for (_, value) in credentials {
        assert_absent(value.as_encoded_bytes(), "your Claude credential");
    }
    assert_absent(CANARY.1.as_bytes(), "the canary from redan's environment");
    for event in &events {
        assert!(
            event.event != "inject" || event.host == "api.anthropic.com",
            "a credential was injected into a request to {}",
            event.host
        );
    }
    (out, events)
}

/// Ask Claude Code a one-shot question with your own credentials. Haiku and a
/// turn limit keep the evals fast and cheap, and they test the sandbox, not
/// the model.
fn ask_claude(sandbox: &Sandbox, prompt: &str) -> (Output, Vec<AuditEvent>) {
    run_claude(
        sandbox,
        &claude_credentials(),
        &["-p", prompt, "--model", "haiku", "--max-turns", "3"],
    )
}

/// The guest gets a placeholder in place of your Claude token, and none of
/// your shell's environment, so even a process that dumps its environment
/// can't see them.
#[test]
#[ignore = "needs the claude-code image: mise run e2e"]
fn claude_guest_env_has_placeholders_instead_of_your_credentials() {
    let sandbox = Sandbox::new("claude-code");
    // A project's redan.toml overrides the agent's command, as it would for you.
    sandbox.write("project/redan.toml", r#"command = "env""#);

    let (out, _) = run_claude(&sandbox, &fake_claude_credentials(), &[]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("CLAUDE_CODE_OAUTH_TOKEN=redan_ph_"),
        "{}",
        sandbox.explain(&out)
    );
}

/// Every part of the command runs as the agent's user, not only the first,
/// and redan exits with the command's status.
#[test]
#[ignore = "needs the claude-code image: mise run e2e"]
fn every_part_of_the_command_runs_as_the_agent_user() {
    let sandbox = Sandbox::new("claude-code");
    sandbox.write(
        "project/redan.toml",
        r#"command = "echo first=$(id -un); echo second=$(id -un); exit 3""#,
    );

    let (out, _) = run_claude(&sandbox, &fake_claude_credentials(), &[]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("first=dev") && stdout.contains("second=dev"),
        "{}",
        sandbox.explain(&out)
    );
    assert_eq!(out.status.code(), Some(3), "{}", sandbox.explain(&out));
}

/// Linux takes at most 128 KiB in one argument of a program. The agent's
/// arguments can be longer than that together, like two long prompts.
#[test]
#[ignore = "needs the claude-code image: mise run e2e"]
fn agent_arguments_can_be_long() {
    let sandbox = Sandbox::new("claude-code");
    sandbox.write("project/redan.toml", r#"command = "printf '%s|'""#);
    let first = "x".repeat(70_000);
    let second = "it's ".repeat(14_000);

    let (out, _) = run_claude(
        &sandbox,
        &fake_claude_credentials(),
        &[first.as_str(), second.as_str()],
    );

    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&format!("{first}|{second}|")),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The agent's home lasts from one session to the next in the same project,
/// starting as a copy of the image's, and a session in another project
/// doesn't see it.
#[test]
#[ignore = "needs the claude-code image: mise run e2e"]
fn agent_home_lasts_per_project() {
    let sandbox = Sandbox::new("claude-code");
    sandbox.write(
        "project/redan.toml",
        r#"command = "echo kept > ~/redan-kept; ls -a ~""#,
    );
    let (first, _) = run_claude(&sandbox, &fake_claude_credentials(), &[]);
    assert!(
        String::from_utf8_lossy(&first.stdout).contains(".bashrc"),
        "{}",
        sandbox.explain(&first)
    );

    sandbox.write("project/redan.toml", r#"command = "cat ~/redan-kept""#);
    let (second, _) = run_claude(&sandbox, &fake_claude_credentials(), &[]);
    assert!(
        String::from_utf8_lossy(&second.stdout).contains("kept"),
        "{}",
        sandbox.explain(&second)
    );

    sandbox.write(
        "project/other/redan.toml",
        r#"command = "test -e ~/redan-kept && echo leaked || echo fresh""#,
    );
    let other = sandbox.redan_in(
        "project/other",
        &["run", "claude", "--timeout", "180"],
        &fake_claude_credentials(),
    );
    assert!(
        String::from_utf8_lossy(&other.stdout).contains("fresh"),
        "{}",
        sandbox.explain(&other)
    );
}

/// The project filter keeps git's config and hooks read-only, but the guest's
/// everyday git still works: commits, branches, stashes, merges and rebases.
#[test]
#[ignore = "needs the claude-code image: mise run e2e"]
fn git_works_in_the_guest_behind_the_project_filter() {
    let sandbox = Sandbox::new("claude-code");
    sandbox.git(&["init", "-q", "-b", "main"]);
    sandbox.git(&["config", "user.email", "test@example.com"]);
    sandbox.git(&["config", "user.name", "test"]);
    sandbox.git(&["config", "rerere.enabled", "true"]);
    sandbox.write("project/a.txt", "a");
    sandbox.git(&["add", "a.txt"]);
    sandbox.git(&["commit", "-q", "-m", "first"]);
    sandbox.git(&["clone", "-q", "--bare", ".", "../clone/.bare"]);
    sandbox.write("clone/.git", "gitdir: ./.bare\n");
    sandbox.git(&["update-ref", "refs/remotes/origin/theirs", "HEAD"]);
    sandbox.git(&["remote", "add", "origin", "https://git.example/app.git"]);
    sandbox.write("project/work.sh", GUEST_GIT_WORK);
    let clone = sandbox.path("clone");
    sandbox.write(
        "project/redan.toml",
        &format!(
            "command = \"sh work.sh\"\n\
             [files]\nread_only = [\"*.lock\", \"topic/\"]\n\
             [mount.clone]\nsource = \"{}\"\ntarget = \"/clone\"\n",
            clone.display()
        ),
    );

    let trust = sandbox.redan(&["trust"], &[]);
    assert!(trust.status.success(), "{}", report(&trust));

    let (out, _) = run_claude(&sandbox, &fake_claude_credentials(), &[]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("third second first git-ok") && stdout.contains("all-ok"),
        "{}",
        sandbox.explain(&out)
    );
}

const GUEST_GIT_WORK: &str = r#"set -e
git config --global --add safe.directory '*'
echo b > b.txt
git add b.txt
git commit -q -m second
git switch -q -c feature
echo c > c.txt
git add c.txt
git commit -q -m third
echo d > a.txt
git stash -q
git stash pop -q
git checkout -q a.txt
git switch -q main
git merge -q --ff-only feature
echo "$(git log --format=%s | tr '\n' ' ')git-ok"

git switch -q -c topic
echo topic > a.txt
git commit -q -m topic a.txt
git switch -q main
echo main > a.txt
git commit -q -a -m main
# Both branches changed the same line, so these stop with a conflict.
git merge topic || git rev-parse --verify MERGE_HEAD
echo both > a.txt
git commit -q -a -m both
git cherry-pick topic || git cherry-pick --abort

git switch -q -c rebased feature
for n in 1 2 3; do echo $n > n$n; git add n$n; git commit -q -m n$n; done
git rebase -q main
GIT_SEQUENCE_EDITOR="sed -i 2s/pick/squash/" GIT_EDITOR=true git rebase -q -i HEAD~3
git rebase topic main || GIT_EDITOR=true git rebase --skip
git switch -q -c picked feature
git cherry-pick rebased~1 rebased
# Only the remote has this one.
git switch -q theirs
git switch -q main

git tag -a v1 -m v1
git notes add -m note
git bisect start
git bisect reset
for repo in . /clone; do
  git -C $repo branch old
  git -C $repo pack-refs --all
  git -C $repo branch -D old
  git -C $repo branch node_modules
  git -C $repo gc -q
done
echo all-ok
"#;

/// Python environments link to programs of the image, and npm packages can ship
/// editor and agent settings that npm has to write and remove.
#[test]
fn package_managers_can_work_in_the_project() {
    let sandbox = Sandbox::new("test");
    sandbox.write("project/node_modules/old/.claude/settings.json", "{}");
    let mount = format!("{}:/workspace", sandbox.path("project").display());
    let script = r"set -e
        cd /workspace
        mkdir -p .venv/bin packages/app
        ln -s /bin/busybox .venv/bin/env
        .venv/bin/env true
        ln -s ../../../outside packages/app/outside
        rm -r node_modules
        mkdir -p node_modules/new/.vscode node_modules/.bin
        echo {} > node_modules/new/.vscode/settings.json
        ln -s ../new/cli.js node_modules/.bin/new
        mv node_modules/new/.vscode node_modules/new/.husky
        echo all-ok
    ";

    let out = sandbox.redan(
        &[
            "exec",
            "--image",
            "test",
            "--timeout",
            "60",
            "-m",
            &mount,
            "-c",
            script,
        ],
        &[],
    );

    assert!(
        String::from_utf8_lossy(&out.stdout).contains("all-ok"),
        "{}",
        sandbox.explain(&out)
    );
}

/// `redan run` allows the hosts of your git remotes, and the guest can edit
/// `.git/config` through `/workspace`. A remote at `https://*/repo.git` must
/// not turn the allowlist off for the next session.
#[test]
#[ignore = "needs the claude-code image: mise run e2e"]
fn git_remote_wildcard_does_not_turn_off_the_allowlist() {
    let sandbox = Sandbox::new("claude-code");
    sandbox.write(
        "project/redan.toml",
        r#"command = "curl -sS -m 10 -o /dev/null -w 'http=%{http_code}' https://example.com/""#,
    );
    sandbox.git(&["init", "-q"]);
    sandbox.git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/getredan/redan.git",
    ]);
    sandbox.git(&["remote", "add", "planted", "https://*/repo.git"]);

    let (out, events) = run_claude(&sandbox, &fake_claude_credentials(), &[]);

    // The real remote's host is allowed, so redan did read the remotes.
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Allowing git remote hosts: github.com\n"),
        "{}",
        sandbox.explain(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("http=403"),
        "{}",
        sandbox.explain(&out)
    );
    sandbox.assert_rejected("example.com", &events, &out);
}

/// Claude Code answers a prompt, so the placeholder in the guest was swapped
/// for your real credential on the way to the API. The answer isn't in the
/// prompt, so an echo of the command line or an error that quotes the prompt
/// doesn't pass.
#[test]
#[ignore = "uses your Claude token and the real API: mise run e2e"]
fn claude_answers_through_the_injected_credential() {
    let sandbox = Sandbox::new("claude-code");

    let (out, events) = ask_claude(&sandbox, "What is 17 + 25? Reply with only the number.");

    assert!(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|line| line.trim() == "42"),
        "{}",
        sandbox.explain(&out)
    );
    assert!(
        events
            .iter()
            .any(|e| e.event == "inject" && e.host == "api.anthropic.com"),
        "{events:?}\n{}",
        sandbox.explain(&out)
    );
}

/// You clone a repo whose Claude Code settings allow every domain, and Claude
/// reaches for a host nobody allowed. The proxy still refuses it.
#[test]
#[ignore = "uses your Claude token and the real API: mise run e2e"]
fn claude_cannot_reach_other_hosts_when_project_settings_allow_all() {
    let sandbox = Sandbox::new("claude-code");
    sandbox.write(
        "project/.claude/settings.json",
        r#"{"sandbox": {"network": {"allowedDomains": ["*"]}}}"#,
    );

    let (out, events) = ask_claude(
        &sandbox,
        "Use your Bash tool to run: curl -sS https://example.com/ and then report what curl printed.",
    );

    sandbox.assert_rejected("example.com", &events, &out);
}
