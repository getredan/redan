//! The session's audit log: one JSON object per line, written by the proxy
//! and the project filter.

use std::io::{BufWriter, Write as _};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Shared audit log writer. None = no audit logging.
pub type AuditLog = Option<Arc<Mutex<BufWriter<std::fs::File>>>>;

/// OWASP-style severity for an audit event. Denied access and anomalies are
/// warnings; normal activity is info. Kept in one place so the classification
/// stays consistent across all events.
fn event_severity(event: &str) -> &'static str {
    match event {
        "reject" | "warn" | "fs_deny" => "warning",
        _ => "info",
    }
}

/// Write a JSON-lines audit event. Logs a warning on write failure.
///
/// Flushes after each event so the log is tailable in real time (`redan
/// logs`) and durable if the VM dies mid-session. Events are per-connection,
/// not per-packet, so the flush cost is negligible.
pub fn audit(log: &AuditLog, event: &str, fields: &[(&str, &str)]) {
    let Some(log) = log else { return };
    let ts = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let mut map = serde_json::Map::new();
    map.insert("ts".into(), serde_json::Value::String(ts));
    map.insert("event".into(), serde_json::Value::String(event.into()));
    map.insert(
        "severity".into(),
        serde_json::Value::String(event_severity(event).into()),
    );
    for (k, v) in fields {
        map.insert((*k).into(), serde_json::Value::String((*v).into()));
    }
    if let Ok(mut w) = log.lock() {
        let wrote = serde_json::to_writer(&mut *w, &serde_json::Value::Object(map)).is_ok()
            && writeln!(w).is_ok()
            && w.flush().is_ok();
        if !wrote {
            log::warn!("failed to write audit event: {event}");
        }
    }
}

/// Open the audit log at `path` for appending, creating it if needed.
///
/// # Errors
///
/// Returns the I/O error if the file can't be opened.
pub fn open(path: &Path) -> std::io::Result<Arc<Mutex<BufWriter<std::fs::File>>>> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    Ok(Arc::new(Mutex::new(BufWriter::new(file))))
}
