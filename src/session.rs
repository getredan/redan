//! Session tracking. Each `redan exec` creates a session with a unique ID.
//!
//! Sessions are stored at `~/.local/state/redan/sessions/<id>/`.
//! Each session directory contains:
//! - `meta.json`: session metadata (image, command, start time, status)
//! - `audit.jsonl`: structured event log (if no --audit-log override)
//! - `redan.log`: redan's own log, and a detached session's output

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
/// it carries over to another project or image.
#[must_use]
pub fn agent_home_dir(rootfs: &Path, project: &Path, dirs: &Dirs) -> PathBuf {
    let key = format!("{}\0{}", rootfs.display(), project.display());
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

/// Where a session's project filters mount what the guest sees, one directory
/// per mount.
#[must_use]
pub fn mounts_dir(id: &str, dirs: &Dirs) -> PathBuf {
    session_dir(id, dirs).join("fuse")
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
    pub command: Option<String>,
    pub started_at: String,
    pub status: SessionStatus,
    #[serde(default)]
    pub pid: Option<u32>,
    /// Path to the unix socket for console I/O. No session sets it yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_socket: Option<String>,
    /// Optional human-friendly name for the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Custom audit log path, if `--audit-log` was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_log: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionStatus {
    Running,
    Finished,
    Failed,
}

impl SessionMeta {
    #[must_use]
    pub fn new(id: &str, image: Option<&str>, command: Option<&str>) -> Self {
        let started_at = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        Self {
            id: id.into(),
            image: image.map(Into::into),
            command: command.map(Into::into),
            started_at,
            status: SessionStatus::Running,
            pid: Some(std::process::id()),
            console_socket: None,
            name: None,
            audit_log: None,
        }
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
        let dir = session_dir(&self.id, dirs);
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("cannot create session dir {}: {e}", dir.display()))?;
        let path = dir.join("meta.json");
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("cannot serialize session meta: {e}"))?;
        std::fs::write(&path, json).map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    /// Check if the session's process is still running.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.pid
            .is_some_and(|pid| Path::new(&format!("/proc/{pid}")).exists())
    }

    /// Whether the session is still going. One that crashed keeps the status
    /// `Running`, so this checks its process too.
    #[must_use]
    pub fn is_running(&self) -> bool {
        matches!(self.status, SessionStatus::Running) && self.is_alive()
    }

    /// Update status and re-save.
    pub fn finish(&mut self, success: bool, dirs: &Dirs) {
        self.status = if success {
            SessionStatus::Finished
        } else {
            SessionStatus::Failed
        };
        let _ = self.save(dirs);
    }
}

/// Path to the console unix socket for a session.
#[must_use]
pub fn console_socket_path(id: &str, dirs: &Dirs) -> std::path::PathBuf {
    session_dir(id, dirs).join("console.sock")
}

/// Delete a session's directory.
///
/// Your project is mounted below it while the session runs, and deleting
/// through that mount would delete your files. The mountpoints go first, with
/// `remove_dir`, which fails if something is mounted there and never deletes
/// what's inside a directory.
///
/// # Errors
///
/// Returns a message if a mount is still up or something can't be deleted.
pub fn remove(id: &str, dirs: &Dirs) -> Result<(), String> {
    let mounts = mounts_dir(id, dirs);
    // Missing if the session never got as far as mounting anything.
    if mounts.exists() {
        let entries = std::fs::read_dir(&mounts)
            .map_err(|e| format!("cannot read {}: {e}", mounts.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("cannot read {}: {e}", mounts.display()))?;
            let mountpoint = entry.path();
            std::fs::remove_dir(&mountpoint)
                .map_err(|e| format!("cannot remove mountpoint {}: {e}", mountpoint.display()))?;
        }
    }
    std::fs::remove_dir_all(session_dir(id, dirs)).map_err(|e| e.to_string())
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

/// List recent sessions, newest first.
#[must_use]
pub fn list_sessions(dirs: &Dirs) -> Vec<SessionMeta> {
    let dir = sessions_dir(dirs);
    let mut sessions: Vec<SessionMeta> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let meta_path = entry.path().join("meta.json");
            if let Ok(content) = std::fs::read_to_string(&meta_path)
                && let Ok(meta) = serde_json::from_str(&content)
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

    #[test]
    fn session_meta_roundtrip() {
        let meta = SessionMeta::new("test123", Some("dev"), Some("bash"));
        let json = serde_json::to_string(&meta).unwrap();
        let parsed: SessionMeta = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.id, "test123");
        assert_eq!(parsed.image.as_deref(), Some("dev"));
    }

    /// Dirs under a temp directory, with a session `aa11` that mounted `fs0`.
    fn session_with_mountpoint(home: &Path) -> (Dirs, PathBuf) {
        let dirs = Dirs::from_env(|var| (var == "HOME").then(|| home.into())).unwrap();
        SessionMeta::new("aa11", None, None).save(&dirs).unwrap();
        let mountpoint = mounts_dir("aa11", &dirs).join("fs0");
        std::fs::create_dir_all(&mountpoint).unwrap();
        (dirs, mountpoint)
    }

    #[test]
    fn remove_deletes_the_session_directory() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, _) = session_with_mountpoint(home.path());

        remove("aa11", &dirs).unwrap();

        assert!(!session_dir("aa11", &dirs).exists());
    }

    #[test]
    fn remove_never_deletes_what_is_inside_a_mountpoint() {
        let home = tempfile::tempdir().unwrap();
        let (dirs, mountpoint) = session_with_mountpoint(home.path());
        let project_file = mountpoint.join("main.py");
        std::fs::write(&project_file, "print('hello')").unwrap();

        let error = remove("aa11", &dirs).unwrap_err();

        assert!(error.contains("fuse/fs0"), "{error}");
        assert!(project_file.exists());
        assert!(session_dir("aa11", &dirs).join("meta.json").exists());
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
        let home = agent_home_dir(image, project, &dirs);

        assert_eq!(home, agent_home_dir(image, project, &dirs));
        assert_ne!(home, agent_home_dir(image, Path::new("/src/other"), &dirs));
        assert_ne!(
            home,
            agent_home_dir(Path::new("/images/pi"), project, &dirs)
        );
        assert_eq!(
            home.parent(),
            Some(Path::new("/home/you/.local/state/redan/homes"))
        );
    }

    #[test]
    fn resolved_audit_log_uses_default_when_no_override() {
        let meta = SessionMeta::new("aabb0011", Some("test"), Some("bash"));
        let path = resolved_audit_log_path(&meta, &dirs());
        assert_eq!(
            path,
            Path::new("/home/you/.local/state/redan/sessions/aabb0011/audit.jsonl")
        );
    }

    #[test]
    fn resolved_audit_log_uses_custom_path_when_set() {
        let mut meta = SessionMeta::new("aabb0011", Some("test"), Some("bash"));
        meta.audit_log = Some("/tmp/custom-events.jsonl".into());
        let path = resolved_audit_log_path(&meta, &dirs());
        assert_eq!(path, PathBuf::from("/tmp/custom-events.jsonl"));
    }

    #[test]
    fn session_meta_roundtrip_with_audit_log() {
        let mut meta = SessionMeta::new("test456", Some("dev"), Some("bash"));
        meta.audit_log = Some("/var/log/redan.jsonl".into());
        let json = serde_json::to_string(&meta).unwrap();
        let parsed: SessionMeta = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.audit_log.as_deref(), Some("/var/log/redan.jsonl"));
    }

    #[test]
    fn session_meta_roundtrip_without_audit_log() {
        let meta = SessionMeta::new("test789", Some("dev"), Some("bash"));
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
        let mut meta = SessionMeta::new("cc001122", Some("test"), Some("bash"));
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
        let mut meta = SessionMeta::new("dd112233", Some("test"), Some("bash"));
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
