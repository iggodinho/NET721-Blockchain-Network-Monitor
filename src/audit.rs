use anyhow::Result;
use chrono::Utc;
use serde::Serialize;
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

/// Simple JSONL audit logger (append-only, best effort).
pub struct AuditLogger {
    path: String,
    file: Mutex<Option<std::fs::File>>,
}

impl AuditLogger {
    pub fn new(path: &str) -> Result<Self> {
        let audit_path = Path::new(path);
        if let Some(parent) = audit_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(audit_path)?;

        Ok(Self {
            path: path.to_string(),
            file: Mutex::new(Some(file)),
        })
    }

    pub fn log<T: Serialize>(&self, kind: &str, payload: &T) {
        let record = json!({
            "ts": Utc::now(),
            "kind": kind,
            "payload": payload,
        });
        if let Ok(mut guard) = self.file.lock() {
            if let Some(file) = guard.as_mut() {
                let _ = writeln!(file, "{}", record);
            }
        }
    }

    pub fn path(&self) -> &str {
        &self.path
    }
}
