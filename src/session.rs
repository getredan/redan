//! Session tracking. Each `redan exec` creates a session with a unique ID.
//!
//! Sessions are stored at `~/.local/state/redan/sessions/<id>/`.
//! Each session directory contains:
//! - `meta.json`: session metadata (image, command, start time, status)
//! - `audit.jsonl`: structured event log (if no --audit-log override)
//! - `redan.log`: redan's own log, and a detached session's output

use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::dirs::Dirs;

/// Short hex session ID (8 chars from random bytes).
#[must_use]
pub fn new_id() -> String {
    use std::io::Read;
    let mut buf = [0u8; 4];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_err()
    {
        // Fallback: the low 32 bits of the nanosecond timestamp
        let [b0, b1, b2, b3, ..] = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_le_bytes();
        buf = [b0, b1, b2, b3];
    }
    hex::encode(&buf)
}

/// Inline hex encoding (avoid adding a dependency).
mod hex {
    use std::fmt::Write;

    pub fn encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    }
}

/// Where sessions keep their state.
#[must_use]
pub fn sessions_dir(dirs: &Dirs) -> PathBuf {
    dirs.state().join("sessions")
}

/// Host directory that holds the agent user's home for `rootfs` in `project`.
///
/// Sessions of the same image in the same project share it, so agent state
/// like Claude's onboarding lasts from one session to the next, and none of
/// it carries over to another project or image. Sessions whose guest gets a
/// login file have a home of their own, because the file stays in it and the
/// other sessions shouldn't see it.
#[must_use]
pub fn agent_home_dir(rootfs: &Path, project: &Path, has_login_file: bool, dirs: &Dirs) -> PathBuf {
    let mut key = format!("{}\0{}", rootfs.display(), project.display());
    if !has_login_file {
        key.push_str("\0no login file");
    }
    let digest = crate::trust::fingerprint(key.as_bytes());
    let hex = digest.trim_start_matches("sha256:");
    dirs.state()
        .join("homes")
        .join(hex.get(..16).unwrap_or(hex))
}

/// Validate session ID format (hex characters only, max 32).
#[must_use]
pub fn valid_session_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 32 && id.chars().all(|c| c.is_ascii_hexdigit())
}

/// Directory for a specific session.
#[must_use]
pub fn session_dir(id: &str, dirs: &Dirs) -> PathBuf {
    sessions_dir(dirs).join(id)
}

/// Create a session's directory if it's missing. Only you can open it, since
/// its logs say what the guest did.
///
/// # Errors
///
/// Returns a message if the directory can't be created.
pub fn create_dir(id: &str, dirs: &Dirs) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt as _;

    let dir = session_dir(id, dirs);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("cannot create session dir {}: {e}", dir.display()))
}

/// Where a session's project filters mount what the guest sees, one directory
/// per mount.
#[must_use]
pub fn mounts_dir(id: &str, dirs: &Dirs) -> PathBuf {
    session_dir(id, dirs).join("fuse")
}

/// The directory a session shares with its guest. It holds copies of staged
/// credentials, so it's deleted when the session ends.
#[must_use]
pub fn guest_share_dir(id: &str, dirs: &Dirs) -> PathBuf {
    session_dir(id, dirs).join("guest")
}

/// Where redan's own log and a detached session's output go.
#[must_use]
pub fn log_path(id: &str, dirs: &Dirs) -> PathBuf {
    session_dir(id, dirs).join("redan.log")
}

/// Default audit log path for a session.
#[must_use]
pub fn audit_log_path(id: &str, dirs: &Dirs) -> PathBuf {
    session_dir(id, dirs).join("audit.jsonl")
}

/// Resolved audit log path: custom path from metadata if set, default otherwise.
#[must_use]
pub fn resolved_audit_log_path(meta: &SessionMeta, dirs: &Dirs) -> PathBuf {
    match &meta.audit_log {
        Some(path) => PathBuf::from(path),
        None => audit_log_path(&meta.id, dirs),
    }
}

/// `path` made absolute against `base`, unchanged if it already is.
fn absolute_from(path: &str, base: &Path) -> String {
    let p = Path::new(path);
    if p.is_absolute() {
        return path.into();
    }
    let joined = base.join(p);
    std::path::absolute(&joined)
        .unwrap_or(joined)
        .to_string_lossy()
        .into_owned()
}

/// Session metadata, written to `meta.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionMeta {
    pub id: String,
    pub image: Option<String>,
    pub command: String,
    pub started_at: String,
    pub status: SessionStatus,
    /// The process that runs the session.
    pub process: Process,
    /// Optional human-friendly name for the session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Custom audit log path, if `--audit-log` was used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_log: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionStatus {
    Running,
    Finished,
    Failed,
    /// Ended from outside, for example by `redan stop` or a closed terminal.
    Stopped,
}

impl SessionMeta {
    /// Metadata for a session that this process runs.
    ///
    /// # Errors
    ///
    /// Returns a message if this process isn't in `/proc`.
    pub fn new(id: &str, image: Option<&str>, command: &str) -> Result<Self, String> {
        let started_at = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        let process =
            Process::find(std::process::id()).ok_or("cannot find this process in /proc")?;
        Ok(Self {
            id: id.into(),
            image: image.map(Into::into),
            command: command.into(),
            started_at,
            status: SessionStatus::Running,
            process,
            name: None,
            audit_log: None,
        })
    }

    /// Set a custom audit log path. A relative path is resolved against the
    /// current directory now, so `redan logs` finds it from anywhere later.
    pub fn set_audit_log(&mut self, path: &str) {
        let cwd = std::env::current_dir().unwrap_or_default();
        self.audit_log = Some(absolute_from(path, &cwd));
    }

    /// Write meta to the session directory. Creates the directory if needed.
    ///
    /// # Errors
    ///
    /// Returns a message if the session directory cannot be created, the
    /// metadata cannot be serialized, or `meta.json` cannot be written.
    pub fn save(&self, dirs: &Dirs) -> Result<(), String> {
        create_dir(&self.id, dirs)?;
        let path = session_dir(&self.id, dirs).join("meta.json");
        // Renamed once it's complete, so nobody reads half of it.
        let unfinished = path.with_extension("json.tmp");
        std::fs::write(&unfinished, self.to_json()?)
            .and_then(|()| std::fs::rename(&unfinished, &path))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| format!("cannot serialize session meta: {e}"))
    }

    /// Whether the session is still going. One that crashed keeps the status
    /// `Running`, so this checks its process too.
    #[must_use]
    pub fn is_running(&self) -> bool {
        matches!(self.status, SessionStatus::Running)
            && Process::find(self.process.pid) == Some(self.process)
    }

    /// Update the status in `meta.json`.
    ///
    /// `redan sessions remove` may be deleting the session at the same time,
    /// so this never creates the file or its directory again.
    ///
    /// # Errors
    ///
    /// Returns a message if the session is gone or `meta.json` can't be
    /// written.
    pub fn finish(&mut self, status: SessionStatus, dirs: &Dirs) -> Result<(), String> {
        self.status = status;
        let path = session_dir(&self.id, dirs).join("meta.json");
        let json = self.to_json()?;
        std::fs::File::options()
            .write(true)
            .truncate(true)
            .open(&path)
            .and_then(|mut file| file.write_all(json.as_bytes()))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))
    }
}

/// A running process. The kernel reuses pids, so the start time tells it from
/// a later one with the same pid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Process {
    pub pid: u32,
    /// In clock ticks since boot.
    pub start_time: u64,
}

impl Process {
    /// The process with this pid, or `None` if no such process is running.
    #[must_use]
    pub fn find(pid: u32) -> Option<Self> {
        let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        let start_time = parse_start_time(&stat)?;
        Some(Self { pid, start_time })
    }
}

/// The start time in the content of `/proc/<pid>/stat`, see
/// <https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html>.
fn parse_start_time(stat: &[u8]) -> Option<u64> {
    let stat = String::from_utf8_lossy(stat);
    // The second field is the command name in parentheses, which can hold
    // spaces and parentheses itself, so start after its closing one.
    let (_, after_name) = stat.rsplit_once(')')?;
    let fields: Vec<&str> = after_name.split_whitespace().collect();
    // Field 3 is the state. A zombie has exited, only its parent didn't
    // notice yet.
    if fields.first() == Some(&"Z") {
        return None;
    }
    // Field 22 is the start time.
    fields.get(19)?.parse().ok()
}

/// Delete what a session shares with its guest, including the copies of staged
/// credentials. Does nothing if it's already gone.
///
/// # Errors
///
/// Returns the OS error if something can't be deleted.
pub fn remove_guest_share(id: &str, dirs: &Dirs) -> std::io::Result<()> {
    if let Err(e) = std::fs::remove_dir_all(guest_share_dir(id, dirs))
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(e);
    }
    Ok(())
}

/// Delete a session's directory.
///
/// Your project is mounted below it while the session runs, and deleting
/// through that mount would delete your files. So the mounts directory only
/// ever goes with `remove_mounts`.
///
/// # Errors
///
/// Returns an error if the session is still running, or the OS error if a mount
/// is still up or something can't be deleted.
pub fn remove(id: &str, dirs: &Dirs) -> std::io::Result<()> {
    let dir = session_dir(id, dirs);
    refuse_symlink(&dir)?;
    // A session that's still starting has no `meta.json` yet. If one shows up
    // from here on, the session runs, and it has to stay listed.
    let meta_path = dir.join("meta.json");
    let has_metadata = meta_path.symlink_metadata().is_ok();
    if load(id, dirs).is_ok_and(|meta| meta.is_running()) {
        let message = format!("it's still running. Stop it first: redan stop {id}");
        return Err(std::io::Error::other(message));
    }

    // First, so your credentials are gone even if a mount can't be removed.
    remove_guest_share(id, dirs)?;
    let mounts = mounts_dir(id, dirs);
    remove_mounts(&mounts)?;
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        if path == mounts || path == meta_path {
            continue;
        }
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(&path)?;
        } else {
            std::fs::remove_file(&path)?;
        }
    }

    // `meta.json` goes last. As long as it's there the session is listed, so
    // you can try again if something above failed.
    if has_metadata {
        std::fs::remove_file(&meta_path)?;
    }
    std::fs::remove_dir(&dir)
}

/// Delete a session's mounts directory and the mountpoints in it.
///
/// `remove_dir` fails if something is mounted there and never deletes what's
/// inside a directory.
fn remove_mounts(mounts: &Path) -> std::io::Result<()> {
    refuse_symlink(mounts)?;
    // Missing if the session never got as far as mounting anything.
    if !mounts.exists() {
        return Ok(());
    }
    for entry in std::fs::read_dir(mounts)? {
        let mountpoint = entry?.path();
        std::fs::remove_dir(&mountpoint).map_err(|e| {
            let message = format!("cannot remove mountpoint {}: {e}", mountpoint.display());
            std::io::Error::new(e.kind(), message)
        })?;
    }
    std::fs::remove_dir(mounts)
}

/// Fail if `path` is a symlink. `read_dir` follows it, so deleting what that
/// lists would delete files that don't belong to redan.
fn refuse_symlink(path: &Path) -> std::io::Result<()> {
    if path.is_symlink() {
        let message = format!("{} is a symlink", path.display());
        return Err(std::io::Error::other(message));
    }
    Ok(())
}

/// Find a session by ID prefix or name. Returns the full session metadata.
#[must_use]
pub fn find_session(id_or_name: Option<&str>, dirs: &Dirs) -> Option<SessionMeta> {
    let sessions = list_sessions(dirs);
    let Some(query) = id_or_name else {
        // No query: return most recent running session, or most recent overall
        if let Some(s) = sessions.iter().find(|s| s.is_running()) {
            return Some(s.clone());
        }
        return sessions.first().cloned();
    };

    // Try exact ID match
    if let Some(s) = sessions.iter().find(|s| s.id == query) {
        return Some(s.clone());
    }
    // Try ID prefix match
    if let Some(s) = sessions.iter().find(|s| s.id.starts_with(query)) {
        return Some(s.clone());
    }
    // Try name match
    sessions
        .iter()
        .find(|s| s.name.as_deref() == Some(query))
        .cloned()
}

/// Read the metadata of session `id`.
///
/// # Errors
///
/// Returns a message if there is no such session or its metadata is damaged.
/// That includes metadata with another session's id, since `remove` would
/// delete that one.
pub fn load(id: &str, dirs: &Dirs) -> Result<SessionMeta, String> {
    let Ok(json) = std::fs::read_to_string(session_dir(id, dirs).join("meta.json")) else {
        return Err(format!("session {id} not found"));
    };
    let meta: SessionMeta =
        serde_json::from_str(&json).map_err(|e| format!("corrupt session metadata: {e}"))?;
    if meta.id != id {
        return Err(format!("corrupt session metadata: its id is {:?}", meta.id));
    }
    Ok(meta)
}

/// List recent sessions, newest first. Leaves out what [`load`] can't read.
#[must_use]
pub fn list_sessions(dirs: &Dirs) -> Vec<SessionMeta> {
    let mut sessions: Vec<SessionMeta> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(sessions_dir(dirs)) {
        for entry in entries.flatten() {
            if let Some(id) = entry.file_name().to_str()
                && let Ok(meta) = load(id, dirs)
            {
                sessions.push(meta);
            }
        }
    }
    sessions.sort_by(|a, b| b.started_at.cmp(&a.started_at));
    sessions
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn dirs() -> Dirs {
        Dirs::from_env(|var| {
            if var == "HOME" {
                Some("/home/you".into())
            } else {
                None
            }
        })
        .unwrap()
    }

    /// Save session `id`, which has ended.
    fn save_session(id: &str, dirs: &Dirs) {
        let mut meta = SessionMeta::new(id, None, "bash").unwrap();
        meta.status = SessionStatus::Finished;
        meta.save(dirs).unwrap();
    }

    #[test]
    fn new_id_is_8_hex_chars() {
        let id = new_id();
        assert_eq!(id.len(), 8);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn session_dir_structure() {
        assert_eq!(
            session_dir("abcd1234", &dirs()),
            Path::new("/home/you/.local/state/redan/sessions/abcd1234")
        );
    }

    /// `redan sessions remove` may be deleting a session while `redan stop`
    /// saves its status. It deletes `meta.json` first and then the directory.
    #[test]
    fn finish_does_not_bring_back_a_removed_session() {
        let home = tempfile::tempdir().unwrap();
        let dirs = Dirs::from_env(|var| (var == "HOME").then(|| home.path().into())).unwrap();
        let mut meta = SessionMeta::new("aa11", None, "bash").unwrap();
        meta.save(&dirs).unwrap();
        let dir = session_dir("aa11", &dirs);

        std::fs::remove_file(dir.join("meta.json")).unwrap();
        meta.finish(SessionStatus::Stopped, &dirs).unwrap_err();
        std::fs::remove_dir(&dir).unwrap();

        meta.finish(SessionStatus::Stopped, &dirs).unwrap_err();
        assert!(!dir.exists());
    }

    /// The logs say what the guest did and which hosts it asked for.
    #[test]
    fn only_you_can_open_a_session_directory() {
        let home = tempfile::tempdir().unwrap();
        let dirs = Dirs::from_env(|var| (var == "HOME").then(|| home.path().into())).unwrap();
        save_session("aa11", &dirs);

        let dir = session_dir("aa11", &dirs);
        let mode = std::fs::metadata(dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn session_meta_roundtrip() {
        let meta = SessionMeta::new("test123", Some("dev"), "bash").unwrap();
        let json = serde_json::to_string(&meta).unwrap();
        let parsed: SessionMeta = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.id, "test123");
        assert_eq!(parsed.image.as_deref(), Some("dev"));
    }

    /// Dirs under a temp directory, with a session `aa11` that mounted `fs0`
    /// and has a file in its guest share.
    fn session_with_mountpoint(home: &Path) -> (Dirs, PathBuf) {
        let dirs = Dirs::from_env(|var| (var == "HOME").then(|| home.into())).unwrap();
        save_session("aa11", &dirs);
        let share = guest_share_dir("aa11", &dirs);
        std::fs::create_dir(&share).unwrap();
        std::fs::write(share.join("ca.pem"), "PEM").unwrap();
        let mountpoint = mounts_dir("aa11", &dirs).join("fs0");
        std::fs::create_dir_all(&mountpoint).unwrap();
        (dirs, mountpoint)
    }

    const RUNNING: &str =
        "1234 (evil) S 1 2) R 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 4242 0 0";

    /// Linux keeps the first 15 bytes of a command name, which can end in the
    /// middle of a character.
    #[test]
    fn start_time_is_found_after_a_command_name_cut_inside_a_character() {
        let mut stat = b"1234 (redan-\xc3".to_vec();
        stat.extend(RUNNING.trim_start_matches("1234 (evil").as_bytes());
        assert_eq!(parse_start_time(&stat), Some(4242));
    }

    #[test]
    fn start_time_is_found_after_a_command_name_with_parentheses() {
        assert_eq!(parse_start_time(RUNNING.as_bytes()), Some(4242));
    }

    #[test]
    fn start_time_is_missing_from_a_truncated_stat() {
        assert_eq!(parse_start_time(b"1234 (sh) S 1 1"), None);
        assert_eq!(parse_start_time(b"1234"), None);
    }

    /// A container's init may never reap the processes it inherits.
    #[test]
    fn a_zombie_has_no_start_time() {
        let zombie = RUNNING.replace(") R ", ") Z ");
        assert_eq!(parse_start_time(zombie.as_bytes()), None);
    }

    #[test]
    fn session_of_this_process_is_running() {
        let meta = SessionMeta::new("aa11", None, "bash").unwrap();
        assert!(meta.is_running());
    }

    #[test]
    fn session_is_not_running_when_another_process_got_its_pid() {
        let mut meta = SessionMeta::new("aa11", None, "bash").unwrap();
        meta.process.start_time += 1;
        assert!(!meta.is_running());
    }

    /// `remove` deletes the directory a listed session names, so one that
    /// names another directory isn't listed.
    #[test]
    fn list_skips_a_session_whose_id_is_not_its_directory() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, _) = session_with_mountpoint(home.path());
        let meta_path = session_dir("aa11", &dirs).join("meta.json");
        let meta = std::fs::read_to_string(&meta_path).unwrap();
        for id in ["", "../homes", "/etc", "bb22"] {
            std::fs::write(&meta_path, meta.replace("aa11", id)).unwrap();
            assert!(list_sessions(&dirs).is_empty(), "{id:?}");
        }
    }

    #[test]
    fn remove_deletes_the_session_directory() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, _) = session_with_mountpoint(home.path());

        remove("aa11", &dirs).unwrap();

        assert!(!session_dir("aa11", &dirs).exists());
    }

    #[test]
    fn remove_refuses_a_running_session() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, _) = session_with_mountpoint(home.path());
        let running = SessionMeta::new("aa11", None, "bash").unwrap();
        running.save(&dirs).unwrap();

        let error = remove("aa11", &dirs).unwrap_err().to_string();

        assert_eq!(error, "it's still running. Stop it first: redan stop aa11");
        assert!(guest_share_dir("aa11", &dirs).exists());
        assert_eq!(list_sessions(&dirs).len(), 1);
    }

    #[test]
    fn remove_never_deletes_what_is_inside_a_mountpoint() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, mountpoint) = session_with_mountpoint(home.path());
        let project_file = mountpoint.join("main.py");
        std::fs::write(&project_file, "print('hello')").unwrap();

        let error = remove("aa11", &dirs).unwrap_err().to_string();

        assert!(error.contains("fuse/fs0"), "{error}");
        assert!(project_file.exists());
        assert!(session_dir("aa11", &dirs).join("meta.json").exists());
        // The copies of your credentials go even if the rest has to stay.
        assert!(!guest_share_dir("aa11", &dirs).exists());
    }

    #[test]
    fn remove_refuses_a_symlink_and_keeps_the_files_it_points_to() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, _) = session_with_mountpoint(home.path());
        let project = home.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("main.py"), "print('hello')").unwrap();
        std::fs::create_dir(project.join("empty")).unwrap();

        let session_link = session_dir("bb22", &dirs);
        std::os::unix::fs::symlink(&project, &session_link).unwrap();
        let mounts_link = mounts_dir("cc33", &dirs);
        save_session("cc33", &dirs);
        std::os::unix::fs::symlink(&project, &mounts_link).unwrap();

        for (id, link) in [("bb22", session_link), ("cc33", mounts_link)] {
            let error = remove(id, &dirs).unwrap_err().to_string();

            assert!(project.join("main.py").exists(), "{id}: {error}");
            assert!(project.join("empty").exists(), "{id}: {error}");
            assert_eq!(error, format!("{} is a symlink", link.display()));
        }
    }

    #[test]
    fn remove_refuses_a_symlink_to_a_missing_directory_and_keeps_the_session() {
        let home = tempfile::tempdir().unwrap();
        let dirs = Dirs::from_env(|var| (var == "HOME").then(|| home.path().into())).unwrap();
        save_session("aa11", &dirs);
        let mounts = mounts_dir("aa11", &dirs);
        std::os::unix::fs::symlink(home.path().join("missing"), &mounts).unwrap();

        let error = remove("aa11", &dirs).unwrap_err().to_string();

        assert_eq!(error, format!("{} is a symlink", mounts.display()));
        assert_eq!(list_sessions(&dirs).len(), 1);
    }

    #[test]
    fn remove_deletes_a_session_without_readable_metadata() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, _) = session_with_mountpoint(home.path());
        let meta_path = session_dir("aa11", &dirs).join("meta.json");
        std::fs::remove_file(&meta_path).unwrap();
        std::os::unix::fs::symlink(home.path().join("missing"), &meta_path).unwrap();

        remove("aa11", &dirs).unwrap();

        assert!(!session_dir("aa11", &dirs).exists());
    }

    /// Without `meta.json` it wouldn't be listed anymore.
    #[test]
    fn remove_keeps_the_metadata_of_a_session_it_cannot_fully_delete() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, _) = session_with_mountpoint(home.path());
        let locked = session_dir("aa11", &dirs).join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("file"), "").unwrap();
        std::fs::set_permissions(&locked, Permissions::from_mode(0o500)).unwrap();
        // tmpfs lists the newest entry first, so this makes `meta.json` come
        // before the locked directory.
        std::fs::remove_file(session_dir("aa11", &dirs).join("meta.json")).unwrap();
        save_session("aa11", &dirs);

        let error = remove("aa11", &dirs).unwrap_err();
        // So the temp directory can be deleted.
        std::fs::set_permissions(&locked, Permissions::from_mode(0o700)).unwrap();

        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(list_sessions(&dirs).len(), 1);
    }

    #[test]
    fn valid_session_id_accepts_hex() {
        assert!(valid_session_id("abcd1234"));
        assert!(valid_session_id("AABB0099"));
        assert!(valid_session_id("0"));
    }

    #[test]
    fn valid_session_id_rejects_traversal() {
        assert!(!valid_session_id("../../etc"));
        assert!(!valid_session_id(""));
        assert!(!valid_session_id("abcd/1234"));
        assert!(!valid_session_id("abc xyz"));
        assert!(!valid_session_id("a".repeat(33).as_str()));
    }

    #[test]
    fn agent_home_dir_is_one_per_image_and_project() {
        let image = Path::new("/images/claude-code");
        let project = Path::new("/src/project");
        let dirs = dirs();
        let home = agent_home_dir(image, project, false, &dirs);

        assert_eq!(home, agent_home_dir(image, project, false, &dirs));
        assert_ne!(
            home,
            agent_home_dir(image, Path::new("/src/other"), false, &dirs)
        );
        assert_ne!(
            home,
            agent_home_dir(Path::new("/images/pi"), project, false, &dirs)
        );
        assert_ne!(home, agent_home_dir(image, project, true, &dirs));
        assert_eq!(
            home.parent(),
            Some(Path::new("/home/you/.local/state/redan/homes"))
        );
    }

    #[test]
    fn resolved_audit_log_uses_default_when_no_override() {
        let meta = SessionMeta::new("aabb0011", Some("test"), "bash").unwrap();
        let path = resolved_audit_log_path(&meta, &dirs());
        assert_eq!(
            path,
            Path::new("/home/you/.local/state/redan/sessions/aabb0011/audit.jsonl")
        );
    }

    #[test]
    fn resolved_audit_log_uses_custom_path_when_set() {
        let mut meta = SessionMeta::new("aabb0011", Some("test"), "bash").unwrap();
        meta.audit_log = Some("/tmp/custom-events.jsonl".into());
        let path = resolved_audit_log_path(&meta, &dirs());
        assert_eq!(path, PathBuf::from("/tmp/custom-events.jsonl"));
    }

    #[test]
    fn session_meta_roundtrip_with_audit_log() {
        let mut meta = SessionMeta::new("test456", Some("dev"), "bash").unwrap();
        meta.audit_log = Some("/var/log/redan.jsonl".into());
        let json = serde_json::to_string(&meta).unwrap();
        let parsed: SessionMeta = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.audit_log.as_deref(), Some("/var/log/redan.jsonl"));
    }

    #[test]
    fn session_meta_roundtrip_without_audit_log() {
        let meta = SessionMeta::new("test789", Some("dev"), "bash").unwrap();
        let json = serde_json::to_string(&meta).unwrap();
        assert!(
            !json.contains("audit_log"),
            "audit_log should be skipped when None"
        );
        let parsed: SessionMeta = serde_json::from_str(&json).unwrap();
        assert!(parsed.audit_log.is_none());
    }

    #[test]
    fn set_audit_log_resolves_relative_path_to_absolute() {
        let mut meta = SessionMeta::new("cc001122", Some("test"), "bash").unwrap();
        meta.set_audit_log("events.jsonl");
        let stored = meta.audit_log.as_deref().unwrap();
        assert!(
            Path::new(stored).is_absolute(),
            "relative path should be resolved to absolute, got: {stored}"
        );
        assert!(stored.ends_with("events.jsonl"));
    }

    #[test]
    fn set_audit_log_preserves_absolute_path() {
        let mut meta = SessionMeta::new("dd112233", Some("test"), "bash").unwrap();
        meta.set_audit_log("/var/log/redan-audit.jsonl");
        assert_eq!(
            meta.audit_log.as_deref(),
            Some("/var/log/redan-audit.jsonl")
        );
    }

    #[test]
    fn absolute_from_resolves_relative_path_against_base() {
        let base = Path::new("/work/project");
        assert_eq!(
            absolute_from("audit-custom.jsonl", base),
            "/work/project/audit-custom.jsonl"
        );
        assert_eq!(
            absolute_from("./logs/a.jsonl", base),
            "/work/project/logs/a.jsonl"
        );
        assert_eq!(absolute_from("/var/log/a.jsonl", base), "/var/log/a.jsonl");
    }
}
