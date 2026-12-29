//! Detached sessions, managed from outside with `redan sessions` and
//! `redan stop`.

use std::path::PathBuf;
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use super::{Sandbox, run_test_agent};

/// The guest says it's up by writing `ready` into the project, then waits to
/// be stopped. `--timeout` ends the session if a test fails before that.
const WAIT_IN_GUEST: &str = "touch /workspace/ready; sleep 60";

#[expect(
    clippy::unwrap_used,
    reason = "test helpers outside a #[test] fn: a failed setup step must fail the test"
)]
impl Sandbox {
    /// Run a `redan` command that boots no VM. It doesn't wait for its turn
    /// like [`Sandbox::redan`], because the detached session it's about could
    /// time out before that.
    fn manage(&self, args: &[&str]) -> Output {
        self.command(env!("CARGO_BIN_EXE_redan"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// Start a detached session and wait until its guest runs. Returns the
    /// session's directory.
    fn start_detached(&self) -> PathBuf {
        let out = run_test_agent(self, &["--detach"], WAIT_IN_GUEST);
        assert!(out.status.success(), "{}", self.explain(&out));

        let ready = self.path("project/ready");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !ready.exists() {
            assert!(Instant::now() < deadline, "{}", self.explain(&out));
            std::thread::sleep(Duration::from_millis(50));
        }

        let mut sessions = std::fs::read_dir(self.path("state/redan/sessions")).unwrap();
        sessions.next().unwrap().unwrap().path()
    }
}

/// The filter mounts your project below the session's directory, so deleting
/// that directory while the session runs would delete your project.
#[test]
fn removing_a_running_session_is_refused_and_keeps_your_project() {
    let sandbox = Sandbox::new("test");
    sandbox.write("project/src/main.py", "print('hello')");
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
    let sandbox = Sandbox::new("test");
    sandbox.write("project/src/main.py", "print('hello')");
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
