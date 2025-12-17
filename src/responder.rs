use crate::audit::AuditLogger;
use crate::models::{ConfirmedAlert, ThreatType};
use anyhow::Result;
use chrono::{DateTime, Utc};
use log::info;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocklistEntry {
    pub source_ip: String,
    pub threat_type: ThreatType,
    pub confirmed_at: DateTime<Utc>,
    pub agents: Vec<String>,
}

#[derive(Clone)]
pub struct Responder {
    blocklist_path: String,
    apply: bool,
    apply_command: Option<String>,
    audit: Option<Arc<AuditLogger>>,
}

impl Responder {
    pub fn new(
        blocklist_path: &str,
        apply: bool,
        apply_command: Option<String>,
        audit: Option<Arc<AuditLogger>>,
    ) -> Self {
        Self {
            blocklist_path: blocklist_path.to_string(),
            apply,
            apply_command,
            audit,
        }
    }

    pub fn load_blocklist(&self) -> Result<Vec<BlocklistEntry>> {
        let path = Path::new(&self.blocklist_path);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let data = fs::read_to_string(path)?;
        let entries: Vec<BlocklistEntry> = serde_json::from_str(&data).unwrap_or_default();
        Ok(entries)
    }

    pub fn save_blocklist(&self, entries: &[BlocklistEntry]) -> Result<()> {
        let path = Path::new(&self.blocklist_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, serde_json::to_string_pretty(entries)?)?;
        Ok(())
    }

    pub fn handle_confirmed(&self, confirmed: &[ConfirmedAlert]) -> Result<()> {
        if confirmed.is_empty() {
            return Ok(());
        }

        let mut blocklist = self.load_blocklist()?;
        for c in confirmed {
            if blocklist
                .iter()
                .any(|e| e.source_ip == c.source_ip && e.threat_type == c.threat_type)
            {
                continue;
            }

            let entry = BlocklistEntry {
                source_ip: c.source_ip.clone(),
                threat_type: c.threat_type.clone(),
                confirmed_at: c.confirmed_at,
                agents: c.agents.clone(),
            };
            blocklist.push(entry.clone());

            if self.apply {
                self.apply_block(&entry);
            } else {
                info!("Responder (dry-run): would block IP {}", entry.source_ip);
            }

            if let Some(audit) = &self.audit {
                audit.log("responder_block", &entry);
            }
        }

        self.save_blocklist(&blocklist)?;
        Ok(())
    }

    fn apply_block(&self, entry: &BlocklistEntry) {
        if let Some(cmd) = &self.apply_command {
            let rendered = cmd.replace("{ip}", &entry.source_ip);
            let parts: Vec<&str> = rendered.split_whitespace().collect();
            if let Some((program, args)) = parts.split_first() {
                let _ = Command::new(program).args(args).spawn();
            }
        }
        info!("Responder: blocking IP {}", entry.source_ip);
    }
}
