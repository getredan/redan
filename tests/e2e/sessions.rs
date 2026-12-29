//! Sessions managed from outside: `redan sessions`, `redan stop`, and a
//! terminal that closes.
//!
//! Each session runs the `test` agent with a made-up credential file, which
//! redan copies into the session's directory for the guest to read.

use std::io::{BufRead as _, BufReader, Read as _};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use super::{Sandbox, contains};

const CREDENTIAL: &str = "redan-e2e-credential-7f20c5";

/// The guest says it's up by writing the credential into the project, then
/// waits to be stopped. `--timeout` ends the session if a test fails before
/// that.
const WAIT_IN_GUEST: &str = "cat /root/.redan-test-agent/token > /workspace/ready; sleep 60";

/// A sandbox with a file in its project and a credential for the `test` agent
/// in its home.
fn session_sandbox() -> Sandbox {
    let sandbox = Sandbox::new("test");
    sandbox.write("project/src/main.py", "print('hello')");
    sandbox.write("home/.redan-test-agent/token", CREDENTIAL);
    sandbox
}

/// Poll `condition` for up to 20 seconds, and fail the test with `what` if it
/// never holds.
fn wait_until(what: &str, condition: impl Fn() -> bool) {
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

    /// Start a detached session and wait until its guest has read the
    /// credential. Returns the session's directory.
    fn start_detached(&self) -> PathBuf {
        let args = ["run", "test", "--detach", "--timeout", "60", "--", "-c"];
        let out = self.redan(&[&args[..], &[WAIT_IN_GUEST]].concat(), &[]);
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

    /// The process that runs the only session in this sandbox.
    fn session_pid(&self) -> String {
        let meta = std::fs::read_to_string(self.session_dir().join("meta.json")).unwrap();
        let meta: serde_json::Value = serde_json::from_str(&meta).unwrap();
        meta["pid"].to_string()
    }

    /// Assert that no copy of the credential is left in the session's
    /// directory, and that the session is listed as stopped.
    fn assert_cleaned_up_and_stopped(&self) {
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
        assert!(listed.contains(" stopped "), "{}", self.explain(&sessions));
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
        format!("session {id} is still running. Stop it first: redan stop {id}\n")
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
    sandbox.assert_cleaned_up_and_stopped();
}

/// A session that doesn't react to SIGTERM gets killed and can't clean up
/// after itself, so `redan stop` does it.
#[test]
fn stop_cleans_up_after_a_session_it_had_to_kill() {
    let sandbox = session_sandbox();
    sandbox.start_detached();
    let pid = sandbox.session_pid();
    let frozen = Command::new("kill").args(["-STOP", &pid]).status().unwrap();
    assert!(frozen.success());

    let stop = sandbox.manage(&["stop"]);

    assert!(stop.status.success(), "{}", sandbox.explain(&stop));
    assert!(
        String::from_utf8_lossy(&stop.stderr).contains("sending SIGKILL"),
        "{}",
        sandbox.explain(&stop)
    );
    sandbox.assert_cleaned_up_and_stopped();
}

/// Closing the terminal window sends the session a SIGHUP.
#[test]
fn closing_the_terminal_deletes_the_sessions_copy_of_your_credentials() {
    let sandbox = session_sandbox();
    let command_line = format!(
        "'{}' run test --timeout 60 -- -c '{WAIT_IN_GUEST}'",
        env!("CARGO_BIN_EXE_redan")
    );
    let mut terminal = sandbox
        .command("script")
        .args(["-q", "-e", "-c", &command_line, "/dev/null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    sandbox.wait_for_guest();
    let session_process = PathBuf::from("/proc").join(sandbox.session_pid());

    // SIGKILL, so `script` can't pass anything on. The terminal goes away
    // with it, like a window that's closed.
    terminal.kill().unwrap();
    terminal.wait().unwrap();

    wait_until("the session ending", || !session_process.exists());
    sandbox.assert_cleaned_up_and_stopped();
}

/// A session can die before its filter has asked the kernel to end it as
/// well. The filter would then keep your project mounted forever.
#[test]
fn a_filter_whose_session_is_gone_never_mounts() {
    let sandbox = session_sandbox();
    let mountpoint = sandbox.path("mountpoint");
    std::fs::create_dir(&mountpoint).unwrap();
    let config = serde_json::json!({
        "source": sandbox.path("project"),
        "mountpoint": mountpoint,
        "hide": [],
        "read_only": [],
        "audit_log": null,
    });

    // The filter's parent is this test, not pid 1.
    let mut filter = sandbox
        .command(env!("CARGO_BIN_EXE_redan"))
        .args(["fuse-filter", "1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Fails if the filter exits without reading it, which is fine.
    let _ = serde_json::to_writer(filter.stdin.take().unwrap(), &config);
    // It prints `ready` once the mount is up.
    let mut line = String::new();
    BufReader::new(filter.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let _ = filter.kill();
    let status = filter.wait().unwrap();
    let mut stderr = String::new();
    filter
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();

    assert_eq!(line, "", "the filter mounted the project");
    assert_eq!(status.code(), Some(1));
    assert_eq!(stderr, "error: the project filter lost its session\n");
}
