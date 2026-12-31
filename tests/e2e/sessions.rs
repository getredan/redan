//! Sessions managed from outside: `redan sessions`, `redan stop`, and a
//! terminal that closes.
//!
//! Each session runs the `test` agent with a made-up credential file, which
//! redan copies into the session's directory for the guest to read.

use std::fs::Permissions;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use redan::session::SessionMeta;

use super::{Sandbox, contains};

const CREDENTIAL: &str = "redan-e2e-credential-7f20c5";

/// The guest says it's up by writing the credential into the project, then
/// waits to be stopped. `--timeout` ends the session if a test fails before
/// that.
const WAIT_IN_GUEST: &str = "cat /root/.redan-test-agent/token > /workspace/ready; sleep 60";

/// Like [`WAIT_IN_GUEST`], but the guest goes on once the test writes
/// `signalled` into the project.
const WAIT_FOR_SIGNAL: &str = "cat /root/.redan-test-agent/token > /workspace/ready; \
                               until [ -e /workspace/signalled ]; do sleep 0.1; done";

/// A sandbox with a file in its project and a credential for the `test` agent
/// in its home.
fn session_sandbox() -> Sandbox {
    let sandbox = Sandbox::new("test");
    sandbox.write("project/src/main.py", "print('hello')");
    sandbox.write("home/.redan-test-agent/token", CREDENTIAL);
    sandbox
}

/// Ends the process with the test, even if the test fails while it runs.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Where your `fusermount3` is. The project filter mounts with it.
#[expect(
    clippy::unwrap_used,
    reason = "a test helper outside a #[test] fn: without fusermount3 the test must fail"
)]
fn fusermount3() -> String {
    let which = Command::new("which").arg("fusermount3").output().unwrap();
    String::from_utf8(which.stdout).unwrap().trim().to_string()
}

/// Send `signal`, like `-INT`, to `target`: a pid, or `-` and the id of a
/// process group.
fn send(signal: &str, target: &str) {
    let sent = Command::new("kill").args([signal, "--", target]).status();
    assert!(
        sent.is_ok_and(|status| status.success()),
        "kill {signal} -- {target} failed"
    );
}

/// Poll `condition` for up to 20 seconds, and fail the test with `what` if it
/// never holds.
fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !condition() {
        assert!(Instant::now() < deadline, "{what} didn't happen in time");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[expect(
    clippy::unwrap_used,
    reason = "test helpers outside a #[test] fn: a failed setup step must fail the test"
)]
impl Sandbox {
    /// Run a `redan` command that boots no VM. It doesn't wait for its turn
    /// like [`Sandbox::redan`], because the session it's about could time out
    /// before that.
    fn manage(&self, args: &[&str]) -> Output {
        self.command(env!("CARGO_BIN_EXE_redan"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// `redan` with `args`, without a terminal and in a process group of its
    /// own. Programs that a shell runs in the background ignore Ctrl-C and
    /// Ctrl-\, and that may include this test, so `env` turns that off.
    fn in_own_group(&self, args: &[&str]) -> Command {
        let mut command = self.command("env");
        command
            .args(["--default-signal=INT,QUIT", env!("CARGO_BIN_EXE_redan")])
            .args(args)
            .process_group(0)
            .stdin(Stdio::null());
        command
    }

    /// Start a detached session and wait until its guest has read the
    /// credential. Returns the session's directory.
    fn start_detached(&self) -> PathBuf {
        let args = [
            "run",
            "test",
            "--detach",
            "--timeout",
            "60",
            "--",
            "-c",
            WAIT_IN_GUEST,
        ];
        let out = self.redan(&args, &[]);
        assert!(out.status.success(), "{}", self.explain(&out));
        self.wait_for_guest();
        self.session_dir()
    }

    fn wait_for_guest(&self) {
        wait_until("the guest reading its credential", || {
            std::fs::read_to_string(self.path("project/ready"))
                .is_ok_and(|token| token == CREDENTIAL)
        });
    }

    /// The directory of the only session in this sandbox.
    fn session_dir(&self) -> PathBuf {
        let mut sessions = std::fs::read_dir(self.path("state/redan/sessions")).unwrap();
        let dir = sessions.next().unwrap().unwrap().path();
        assert!(sessions.next().is_none(), "more than one session");
        dir
    }

    /// The metadata of the only session in this sandbox.
    fn session_meta(&self) -> SessionMeta {
        let meta = std::fs::read_to_string(self.session_dir().join("meta.json")).unwrap();
        serde_json::from_str(&meta).unwrap()
    }

    /// Assert that no copy of the credential is left in the session's
    /// directory, and that `redan sessions` lists it with `status`.
    fn assert_cleaned_up(&self, status: &str) {
        let session_dir = self.session_dir();
        for (path, content) in self.files() {
            assert!(
                !path.starts_with(&session_dir) || !contains(&content, CREDENTIAL.as_bytes()),
                "a copy of the credential is left in {}",
                path.display()
            );
        }
        assert!(!session_dir.join("guest").exists());

        let sessions = self.manage(&["sessions"]);
        let listed = String::from_utf8_lossy(&sessions.stdout);
        assert!(
            listed.contains(&format!(" {status} ")),
            "{}",
            self.explain(&sessions)
        );
    }
}

/// The filter mounts your project below the session's directory, so deleting
/// that directory while the session runs would delete your project.
#[test]
fn removing_a_running_session_is_refused_and_keeps_your_project() {
    let sandbox = session_sandbox();
    let session_dir = sandbox.start_detached();
    let id = session_dir.file_name().unwrap().to_str().unwrap();

    let remove = sandbox.manage(&["sessions", "remove", id]);
    let kept = sandbox.path("project/src/main.py").exists();
    let stop = sandbox.manage(&["stop", id]);

    assert!(kept, "the project was deleted");
    assert_eq!(remove.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&remove.stderr),
        format!("cannot remove session {id}: it's still running. Stop it first: redan stop {id}\n")
    );
    assert!(stop.status.success(), "{}", sandbox.explain(&stop));
}

/// A session can look dead while its filter still has the project mounted,
/// for example when its metadata is damaged.
#[test]
fn removing_exited_sessions_never_deletes_through_a_live_mount() {
    let sandbox = session_sandbox();
    let session_dir = sandbox.start_detached();
    let meta_path = session_dir.join("meta.json");
    let meta = std::fs::read_to_string(&meta_path).unwrap();
    std::fs::write(&meta_path, meta.replace("\"running\"", "\"finished\"")).unwrap();

    let remove = sandbox.manage(&["sessions", "remove"]);
    let kept = sandbox.path("project/src/main.py").exists();
    // Back to how it was, for `stop` to end the session.
    std::fs::write(&meta_path, meta).unwrap();
    let stop = sandbox.manage(&["stop"]);

    assert!(kept, "the project was deleted");
    let stderr = String::from_utf8_lossy(&remove.stderr);
    assert!(stderr.contains("fuse/fs0"), "{stderr}");
    assert!(stderr.contains("removed 0 exited session(s)"), "{stderr}");
    assert!(stop.status.success(), "{}", sandbox.explain(&stop));
}

#[test]
fn stop_deletes_the_sessions_copy_of_your_credentials() {
    let sandbox = session_sandbox();
    sandbox.start_detached();

    let stop = sandbox.manage(&["stop"]);

    assert!(stop.status.success(), "{}", sandbox.explain(&stop));
    assert!(
        !String::from_utf8_lossy(&stop.stderr).contains("SIGKILL"),
        "{}",
        sandbox.explain(&stop)
    );
    sandbox.assert_cleaned_up("stopped");
}

/// Ctrl-C goes to everything the script in your terminal started, unless it
/// has its own process group.
#[test]
fn a_detached_session_survives_ctrl_c_in_the_script_that_started_it() {
    let sandbox = session_sandbox();
    let start = format!(
        "'{}' run test --detach --timeout 60 -- -c '{WAIT_FOR_SIGNAL}'; sleep 60",
        env!("CARGO_BIN_EXE_redan")
    );
    // Programs that a shell runs in the background ignore Ctrl-C, and that may
    // include this test.
    let script = sandbox
        .command("env")
        .args(["--default-signal=INT", "sh", "-c", &start])
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut script = KillOnDrop(script);
    sandbox.wait_for_guest();

    send("-INT", &format!("-{}", script.0.id()));
    script.0.wait().unwrap();
    sandbox.write("project/signalled", "");

    let session = sandbox.session_meta();
    wait_until("the session ending", || !session.is_running());
    sandbox.assert_cleaned_up("finished");
}

/// A session that doesn't react to SIGTERM gets killed and can't clean up
/// after itself, so `redan stop` does it.
#[test]
fn stop_cleans_up_after_a_session_it_had_to_kill() {
    let sandbox = session_sandbox();
    sandbox.start_detached();
    send("-STOP", &sandbox.session_meta().process.pid.to_string());

    let stop = sandbox.manage(&["stop"]);

    assert!(stop.status.success(), "{}", sandbox.explain(&stop));
    assert!(
        String::from_utf8_lossy(&stop.stderr).contains("sending SIGKILL"),
        "{}",
        sandbox.explain(&stop)
    );
    sandbox.assert_cleaned_up("stopped");
}

/// Otherwise `redan sessions remove` fails right after a session.
#[test]
fn your_project_is_unmounted_once_redan_exits() {
    let sandbox = session_sandbox();

    let out = sandbox.redan(&["run", "test", "--", "-c", "true"], &[]);
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap();

    assert!(out.status.success(), "{}", sandbox.explain(&out));
    let session_dir = sandbox.session_dir();
    assert!(
        !mounts.contains(session_dir.to_str().unwrap()),
        "still mounted:\n{mounts}"
    );
}

/// A session that was killed can't clean up after itself, so the next one
/// does it.
#[test]
fn a_new_session_cleans_up_after_one_that_was_killed() {
    let sandbox = session_sandbox();
    let killed_dir = sandbox.start_detached();
    let killed = sandbox.session_meta();
    send("-KILL", &killed.process.pid.to_string());
    wait_until("the session ending", || !killed.is_running());
    assert!(killed_dir.join("guest").exists());

    let out = sandbox.redan(&["exec", "--image", "test", "-c", "true"], &[]);

    assert!(out.status.success(), "{}", sandbox.explain(&out));
    assert!(!killed_dir.join("guest").exists());
}

/// Until the guest runs, Ctrl-C is meant for redan. The session has to clean
/// up then too, so it can't just die. The guest must not start anymore: Ctrl-C
/// also ends the `git` that redan asks which files to protect.
#[test]
fn ctrl_c_while_your_project_gets_mounted_ends_the_session() {
    let sandbox = session_sandbox();
    // The project filter runs this `fusermount3` to mount, and redan runs the
    // filter. To unmount (`-u`), redan runs it itself.
    let script = format!(
        "#!/bin/sh\n[ \"$1\" = -u ] || kill -INT $(ps -o ppid= -p $PPID)\nexec '{}' \"$@\"\n",
        fusermount3()
    );
    sandbox.write("bin/fusermount3", &script);
    let bin = sandbox.path("bin");
    std::fs::set_permissions(bin.join("fusermount3"), Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());

    let out = sandbox
        .in_own_group(&["run", "test", "--timeout", "20", "--", "-c", WAIT_IN_GUEST])
        .env("PATH", path)
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1), "{}", sandbox.explain(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("stopped before the guest started"),
        "{}",
        sandbox.explain(&out)
    );
    sandbox.assert_cleaned_up("stopped");
}

/// Ctrl-\ sends SIGQUIT. In a terminal the guest gets the key, but not when
/// redan reads its input from somewhere else.
#[test]
fn ctrl_backslash_deletes_the_sessions_copy_of_your_credentials() {
    let sandbox = session_sandbox();
    let session = sandbox
        .in_own_group(&["run", "test", "--timeout", "60", "--", "-c", WAIT_IN_GUEST])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut session = KillOnDrop(session);
    sandbox.wait_for_guest();

    send("-QUIT", &format!("-{}", session.0.id()));

    wait_until("redan ending", || session.0.try_wait().unwrap().is_some());
    sandbox.assert_cleaned_up("stopped");
}

/// In a terminal the guest gets Ctrl-C as a key. A program like `timeout` can
/// still send the signal, and then it ends the VM process.
#[test]
fn a_sigint_from_another_program_ends_a_session_in_a_terminal() {
    let sandbox = session_sandbox();
    let script = format!("'{WAIT_IN_GUEST}'");
    let terminal = sandbox
        .in_terminal(&["run", "test", "--timeout", "60", "--", "-c", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _terminal = KillOnDrop(terminal);
    sandbox.wait_for_guest();
    let session = sandbox.session_meta();

    send("-INT", &format!("-{}", session.process.pid));

    wait_until("the session ending", || !session.is_running());
    sandbox.assert_cleaned_up("failed");
}

/// A script can ignore Ctrl-C for the programs it starts.
#[test]
fn an_ignored_sigint_does_not_end_a_session_in_a_terminal() {
    let sandbox = session_sandbox();
    let command_line = format!(
        "trap '' INT; '{}' run test --timeout 60 -- -c '{WAIT_FOR_SIGNAL}'",
        env!("CARGO_BIN_EXE_redan")
    );
    let terminal = sandbox
        .command("script")
        .args(["-q", "-e", "-c", &command_line, "/dev/null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _terminal = KillOnDrop(terminal);
    sandbox.wait_for_guest();
    let session = sandbox.session_meta();

    let vm_process = Command::new("pgrep")
        .args(["-P", &session.process.pid.to_string(), "--newest"])
        .output()
        .unwrap();
    let vm_process = String::from_utf8(vm_process.stdout).unwrap();
    send("-INT", vm_process.trim());
    sandbox.write("project/signalled", "");

    wait_until("the session ending", || !session.is_running());
    sandbox.assert_cleaned_up("finished");
}

/// Closing the terminal window sends the session a SIGHUP.
#[test]
fn closing_the_terminal_deletes_the_sessions_copy_of_your_credentials() {
    let sandbox = session_sandbox();
    let script = format!("'{WAIT_IN_GUEST}'");
    let mut terminal = sandbox
        .in_terminal(&["run", "test", "--timeout", "60", "--", "-c", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    sandbox.wait_for_guest();
    let session = sandbox.session_meta();

    // SIGKILL, so `script` can't pass anything on. The terminal goes away
    // with it, like a window that's closed.
    terminal.kill().unwrap();
    terminal.wait().unwrap();

    wait_until("the session ending", || !session.is_running());
    sandbox.assert_cleaned_up("stopped");
}

/// Nothing checks for a stop request while redan waits for Vault, so the
/// signal has to end it right away.
#[test]
fn a_closed_terminal_ends_a_session_that_waits_for_vault() {
    let sandbox = session_sandbox();
    let vault = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", vault.local_addr().unwrap());
    let secret = "TOKEN=vault://ci#token:api.fake.test";
    let session = sandbox
        .command(env!("CARGO_BIN_EXE_redan"))
        .args(["run", "test", "--secret", secret, "--", "-c", "true"])
        .env("VAULT_ADDR", address)
        .env("VAULT_TOKEN", "made-up")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut session = KillOnDrop(session);
    // Accepts the request and never answers it.
    vault.set_nonblocking(true).unwrap();
    let mut request = None;
    wait_until("redan asking Vault", || {
        request = vault.accept().ok();
        request.is_some()
    });

    send("-HUP", &session.0.id().to_string());

    wait_until("redan ending", || session.0.try_wait().unwrap().is_some());
}

/// Chrome starts after your credentials were copied for the guest, and here
/// there is none.
#[test]
fn a_session_that_fails_to_start_deletes_its_copy_of_your_credentials() {
    let sandbox = session_sandbox();
    let bin = sandbox.path("bin");
    std::fs::create_dir(&bin).unwrap();
    // The project filter needs this one.
    std::os::unix::fs::symlink(fusermount3(), bin.join("fusermount3")).unwrap();

    let out = sandbox.redan(
        &["run", "test", "--browser", "--", "-c", "true"],
        &[("PATH", bin.into())],
    );

    assert_eq!(out.status.code(), Some(1), "{}", sandbox.explain(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no Chrome/Chromium binary found"),
        "{}",
        sandbox.explain(&out)
    );
    sandbox.assert_cleaned_up("failed");
}

/// In a terminal redan logs to a file, and nobody would look for this there.
#[test]
fn you_are_told_when_a_session_cannot_delete_its_copy_of_your_credentials() {
    let sandbox = session_sandbox();
    let script = format!("'{WAIT_FOR_SIGNAL}'");
    let session = sandbox
        .in_terminal(&["run", "test", "--timeout", "20", "--", "-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    sandbox.wait_for_guest();
    let share = sandbox.session_dir().join("guest");
    std::fs::set_permissions(&share, Permissions::from_mode(0o500)).unwrap();

    sandbox.write("project/signalled", "");
    let out = session.wait_with_output().unwrap();
    // So the temp directory can be deleted.
    std::fs::set_permissions(&share, Permissions::from_mode(0o700)).unwrap();

    let expected = format!("warning: cannot remove {}: ", share.display());
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&expected),
        "{}",
        sandbox.explain(&out)
    );
}

/// Your shell sends Ctrl-C to every process of the session, and it's meant for
/// the guest. A closed terminal doesn't end a session you started with
/// `nohup`. The guest has to keep your project in both cases.
#[test]
fn ctrl_c_and_nohup_leave_the_guest_running_with_your_project() {
    let sandbox = session_sandbox();
    let script = format!("trap : INT; {WAIT_FOR_SIGNAL}; cat /workspace/src/main.py");
    let session = sandbox
        .command("nohup")
        .arg(env!("CARGO_BIN_EXE_redan"))
        .args(["run", "test", "--timeout", "10", "--", "-c", &script])
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    sandbox.wait_for_guest();

    let group = format!("-{}", session.id());
    send("-INT", &group);
    send("-HUP", &group);
    sandbox.write("project/signalled", "");
    let out = session.wait_with_output().unwrap();

    assert!(
        String::from_utf8_lossy(&out.stdout).contains("print('hello')"),
        "{}",
        sandbox.explain(&out)
    );
}

/// A session can die before its filter has asked the kernel to end it as
/// well. The filter would then keep your project mounted forever.
#[test]
fn a_filter_whose_session_is_gone_refuses_to_start() {
    let sandbox = Sandbox::new("test");

    // The filter's parent is this test, not pid 1.
    let filter = sandbox.manage(&["fuse-filter", "1"]);

    assert_eq!(filter.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&filter.stderr),
        "error: the project filter lost its session\n"
    );
}
