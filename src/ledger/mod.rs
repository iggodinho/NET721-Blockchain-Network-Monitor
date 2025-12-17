use crate::crypto::CryptoManager;
use crate::models::{ThreatReport, ThreatType};
use anyhow::Result;
use base64::{Engine as _, engine::general_purpose};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use uuid::Uuid;

pub type Cursor = usize;

fn sort_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let mut sorted = serde_json::Map::new();
            let mut keys: Vec<_> = map.keys().cloned().collect();
            keys.sort();
            for k in keys {
                let mut v = map.remove(&k).unwrap();
                sort_value(&mut v);
                sorted.insert(k, v);
            }
            *map = sorted;
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                sort_value(v);
            }
        }
        _ => {}
    }
}

fn to_canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut val = serde_json::to_value(value)?;
    sort_value(&mut val);
    let s = serde_json::to_string(&val)?; // compact, no spaces
    Ok(s.into_bytes())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnChainAlert {
    pub entry_id: String,
    pub report_id: String,
    pub report_hash: String,
    pub agent_id: String,
    pub timestamp: DateTime<Utc>,
    pub threat_type: Option<ThreatType>,
    pub source_ip: Option<String>,
    pub agent_pubkey_hash: Option<String>,
}

fn default_ledger_version() -> u32 {
    // Missing version fields are treated as legacy v0.
    0
}
fn default_hash_alg() -> String {
    "sha256".to_string()
}
fn default_encoding() -> String {
    "base64".to_string()
}
fn default_chain_id() -> String {
    String::new()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    #[serde(default = "default_ledger_version")]
    pub ledger_version: u32,
    #[serde(default = "default_hash_alg")]
    pub hash_alg: String,
    #[serde(default = "default_encoding")]
    pub encoding: String,
    #[serde(default = "default_chain_id")]
    pub chain_id: String,
    pub payload: OnChainAlert,
    pub prev_entry_hash: String,
    pub entry_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_sig: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct LedgerMetadata {
    chain_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerHeadCheckpoint {
    chain_id: String,
    head_hash: String,
    timestamp: DateTime<Utc>,
    signer_agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
}

#[derive(Serialize)]
struct LedgerHeadUnsigned<'a> {
    chain_id: &'a str,
    head_hash: &'a str,
    timestamp: DateTime<Utc>,
    signer_agent_id: &'a str,
}

impl LedgerHeadCheckpoint {
    fn signing_bytes(&self) -> Result<Vec<u8>> {
        let unsigned = LedgerHeadUnsigned {
            chain_id: &self.chain_id,
            head_hash: &self.head_hash,
            timestamp: self.timestamp,
            signer_agent_id: &self.signer_agent_id,
        };
        Ok(to_canonical_bytes(&unsigned)?)
    }
}

struct LedgerSigner {
    agent_id: String,
    crypto: CryptoManager,
}

pub trait LedgerConnector: Send + Sync {
    fn publish_alert(&mut self, alert: &OnChainAlert) -> Result<String>;
    fn verify_alert(&mut self, report_id: &str, report_hash: &str) -> Result<bool>;
    fn fetch_alerts_since(&mut self, cursor: Cursor) -> Result<(Vec<LedgerEntry>, Cursor)>;
    fn was_published(&mut self, report_id: &str) -> Result<bool>;
}

pub struct FileLedger {
    path: String,
    meta_path: String,
    head_path: String,
    chain_id: String,
    signer: Option<LedgerSigner>,
}

fn meta_path_for(path: &str) -> String {
    format!("{path}.meta.json")
}

fn head_path_for(path: &str) -> String {
    format!("{path}.head.json")
}

impl FileLedger {
    pub fn new(path: &str) -> Self {
        Self {
            path: path.to_string(),
            meta_path: meta_path_for(path),
            head_path: head_path_for(path),
            chain_id: String::new(),
            signer: None,
        }
    }

    pub fn with_signer(path: &str, agent_id: &str, key_path: &Path) -> Result<Self> {
        let mut crypto = CryptoManager::new();
        crypto.load_or_generate_keypair(key_path)?;
        Ok(Self {
            path: path.to_string(),
            meta_path: meta_path_for(path),
            head_path: head_path_for(path),
            chain_id: String::new(),
            signer: Some(LedgerSigner {
                agent_id: agent_id.to_string(),
                crypto,
            }),
        })
    }

    fn ensure_meta(&mut self) -> Result<()> {
        if !self.chain_id.is_empty() {
            return Ok(());
        }

        let meta_path = PathBuf::from(&self.meta_path);
        if let Some(parent) = meta_path.parent() {
            fs::create_dir_all(parent)?;
        }

        if meta_path.exists() {
            let data = fs::read_to_string(&meta_path)?;
            if let Ok(meta) = serde_json::from_str::<LedgerMetadata>(&data) {
                if !meta.chain_id.is_empty() {
                    self.chain_id = meta.chain_id;
                    return Ok(());
                }
            }
        }

        self.chain_id = Uuid::new_v4().to_string();
        let meta = LedgerMetadata {
            chain_id: self.chain_id.clone(),
        };
        fs::write(meta_path, serde_json::to_string_pretty(&meta)?)?;
        Ok(())
    }

    fn genesis_payload(&self) -> OnChainAlert {
        OnChainAlert {
            entry_id: "GENESIS".to_string(),
            report_id: "GENESIS".to_string(),
            report_hash: "GENESIS".to_string(),
            agent_id: "system".to_string(),
            timestamp: DateTime::<Utc>::from(UNIX_EPOCH),
            threat_type: Some(ThreatType::Genesis),
            source_ip: Some("GENESIS".to_string()),
            agent_pubkey_hash: None,
        }
    }

    fn ensure_file(&mut self) -> Result<()> {
        self.ensure_meta()?;

        let path = Path::new(&self.path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut need_genesis = false;
        if !path.exists() {
            need_genesis = true;
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&self.path)?;

        let metadata = file.metadata()?;
        if metadata.len() == 0 {
            need_genesis = true;
        }

        if need_genesis {
            let payload = self.genesis_payload();
            let entry_hash = Self::compute_entry_hash_v1(&payload, &self.chain_id, "");
            let entry_sig = self.sign_entry(&entry_hash)?;
            let genesis = LedgerEntry {
                ledger_version: 1,
                hash_alg: default_hash_alg(),
                encoding: default_encoding(),
                chain_id: self.chain_id.clone(),
                payload,
                prev_entry_hash: String::new(),
                entry_hash: entry_hash.clone(),
                entry_sig,
            };
            let line = serde_json::to_string(&genesis)?;
            writeln!(file, "{}", line)?;
            self.update_head(&entry_hash)?;
        }

        Ok(())
    }

    #[allow(dead_code)]
    fn compute_entry_hash_v0(payload: &OnChainAlert, prev_entry_hash: &str) -> String {
        // Legacy hash for compatibility with old records.
        let data = serde_json::to_vec(payload).unwrap_or_default();
        let combined = [prev_entry_hash.as_bytes(), data.as_slice()].concat();
        CryptoManager::compute_hash(&combined)
    }

    fn compute_entry_hash_v1(
        payload: &OnChainAlert,
        chain_id: &str,
        prev_entry_hash: &str,
    ) -> String {
        #[derive(Serialize)]
        struct EntryHashMaterial<'a> {
            ledger_version: u32,
            hash_alg: &'a str,
            encoding: &'a str,
            chain_id: &'a str,
            payload: &'a OnChainAlert,
            prev_entry_hash: &'a str,
        }

        let material = EntryHashMaterial {
            ledger_version: 1,
            hash_alg: "sha256",
            encoding: "base64",
            chain_id,
            payload,
            prev_entry_hash,
        };
        let bytes = to_canonical_bytes(&material).unwrap_or_default();
        CryptoManager::compute_hash(&bytes)
    }

    fn sign_entry(&self, entry_hash: &str) -> Result<Option<String>> {
        if let Some(signer) = &self.signer {
            let sig = signer.crypto.sign_data(entry_hash.as_bytes())?;
            return Ok(Some(sig));
        }
        Ok(None)
    }

    fn read_entries(&mut self) -> Result<Vec<LedgerEntry>> {
        self.ensure_file()?;
        if !Path::new(&self.path).exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        for line in reader.lines() {
            let l = line?;
            if l.trim().is_empty() {
                continue;
            }

            if let Ok(mut entry) = serde_json::from_str::<LedgerEntry>(&l) {
                if entry.chain_id.is_empty() {
                    entry.chain_id = self.chain_id.clone();
                }
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    fn needs_normalization(&self, entries: &[LedgerEntry]) -> bool {
        if entries.is_empty() {
            return true;
        }

        if entries.iter().any(|e| e.ledger_version == 0) {
            return true;
        }

        if entries
            .iter()
            .any(|e| e.chain_id.is_empty() || e.chain_id != self.chain_id)
        {
            return true;
        }

        if entries
            .iter()
            .any(|e| e.hash_alg != default_hash_alg() || e.encoding != default_encoding())
        {
            return true;
        }

        if entries
            .first()
            .map(|e| !e.prev_entry_hash.is_empty())
            .unwrap_or(false)
        {
            return true;
        }

        // More than one genesis marker (prev_entry_hash == "") anywhere after the first entry.
        if entries.iter().skip(1).any(|e| e.prev_entry_hash.is_empty()) {
            return true;
        }

        // Verify linkage and hashes. Any mismatch means we need to rebuild deterministically.
        let mut prev = "";
        for entry in entries {
            if entry.prev_entry_hash != prev {
                return true;
            }
            let expected = Self::compute_entry_hash_v1(&entry.payload, &self.chain_id, prev);
            if expected != entry.entry_hash {
                return true;
            }
            prev = &entry.entry_hash;
        }

        false
    }

    fn rebuild_entries(&self, payloads: Vec<OnChainAlert>) -> Result<Vec<LedgerEntry>> {
        let mut prev_hash = String::new();
        let mut rebuilt = Vec::new();

        // Always start with a single genesis entry.
        let mut materials = vec![self.genesis_payload()];
        for payload in payloads {
            // Skip any legacy extra genesis markers.
            if payload.entry_id == "GENESIS" || payload.report_id == "GENESIS" {
                continue;
            }
            materials.push(payload);
        }

        for payload in materials {
            let entry_hash = Self::compute_entry_hash_v1(&payload, &self.chain_id, &prev_hash);
            let entry_sig = self.sign_entry(&entry_hash)?;
            rebuilt.push(LedgerEntry {
                ledger_version: 1,
                hash_alg: default_hash_alg(),
                encoding: default_encoding(),
                chain_id: self.chain_id.clone(),
                payload,
                prev_entry_hash: prev_hash.clone(),
                entry_hash: entry_hash.clone(),
                entry_sig,
            });
            prev_hash = entry_hash;
        }

        Ok(rebuilt)
    }

    fn write_entries(&self, entries: &[LedgerEntry]) -> Result<()> {
        let tmp_path = PathBuf::from(format!("{}.tmp", &self.path));
        if let Some(parent) = tmp_path.parent() {
            fs::create_dir_all(parent)?;
        }

        {
            let mut tmp = File::create(&tmp_path)?;
            for entry in entries {
                writeln!(tmp, "{}", serde_json::to_string(entry)?)?;
            }
            tmp.sync_all()?;
        }

        fs::rename(tmp_path, &self.path)?;
        Ok(())
    }

    fn normalize_ledger(&mut self) -> Result<Vec<LedgerEntry>> {
        self.ensure_file()?;
        let entries = self.read_entries()?;
        if !self.needs_normalization(&entries) {
            if let Some(last) = entries.last() {
                let _ = self.update_head(&last.entry_hash);
            }
            return Ok(entries);
        }

        let payloads: Vec<OnChainAlert> = entries.into_iter().map(|e| e.payload).collect();
        let rebuilt = self.rebuild_entries(payloads)?;
        self.write_entries(&rebuilt)?;
        if let Some(last) = rebuilt.last() {
            let _ = self.update_head(&last.entry_hash);
        }
        Ok(rebuilt)
    }

    fn update_head(&self, head_hash: &str) -> Result<()> {
        if head_hash.is_empty() {
            return Ok(());
        }

        let checkpoint = LedgerHeadCheckpoint {
            chain_id: self.chain_id.clone(),
            head_hash: head_hash.to_string(),
            timestamp: Utc::now(),
            signer_agent_id: self
                .signer
                .as_ref()
                .map(|s| s.agent_id.clone())
                .unwrap_or_else(|| "unknown".to_string()),
            signature: None,
        };

        let mut checkpoint = checkpoint;
        if let Some(signer) = &self.signer {
            let bytes = checkpoint.signing_bytes()?;
            checkpoint.signature = Some(signer.crypto.sign_data(&bytes)?);
        }

        let head_path = PathBuf::from(&self.head_path);
        if let Some(parent) = head_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(head_path, serde_json::to_string_pretty(&checkpoint)?)?;
        Ok(())
    }

    pub fn was_published(&mut self, report_id: &str) -> Result<bool> {
        let entries = self.normalize_ledger()?;
        Ok(entries
            .iter()
            .any(|entry| entry.payload.report_id == report_id))
    }
}

/// Verify an on-chain entry against a full ThreatReport (hash + signature + pubkey hash).
pub fn verify_entry_with_report(entry: &LedgerEntry, report: &ThreatReport) -> Result<bool> {
    if entry.payload.report_id != report.id || entry.payload.report_hash != report.hash {
        return Ok(false);
    }

    // Verify the report signature and its internal hash.
    if !report.verify()? {
        return Ok(false);
    }

    // If the on-chain payload advertises the agent pubkey hash, ensure it matches the report pubkey.
    if let (Some(on_chain_pk_hash), Some(report_pk_b64)) =
        (&entry.payload.agent_pubkey_hash, &report.agent_public_key)
    {
        let pk_bytes = general_purpose::STANDARD.decode(report_pk_b64)?;
        let computed = CryptoManager::compute_hash(&pk_bytes);
        if &computed != on_chain_pk_hash {
            return Ok(false);
        }
    }

    Ok(true)
}

impl LedgerConnector for FileLedger {
    fn publish_alert(&mut self, alert: &OnChainAlert) -> Result<String> {
        let entries = self.normalize_ledger()?;

        if let Some(existing) = entries
            .iter()
            .find(|entry| entry.payload.report_id == alert.report_id)
        {
            return Ok(existing.entry_hash.clone());
        }

        let last_hash = entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_default();

        let mut payload = alert.clone();
        if payload.entry_id.is_empty() {
            payload.entry_id = Uuid::new_v4().to_string();
        }

        let entry_hash = Self::compute_entry_hash_v1(&payload, &self.chain_id, &last_hash);
        let entry_sig = self.sign_entry(&entry_hash)?;
        let entry = LedgerEntry {
            ledger_version: 1,
            hash_alg: default_hash_alg(),
            encoding: default_encoding(),
            chain_id: self.chain_id.clone(),
            payload,
            prev_entry_hash: last_hash,
            entry_hash: entry_hash.clone(),
            entry_sig,
        };

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{}", serde_json::to_string(&entry)?)?;

        let _ = self.update_head(&entry_hash);
        Ok(entry_hash)
    }

    fn verify_alert(&mut self, report_id: &str, report_hash: &str) -> Result<bool> {
        let entries = self.normalize_ledger()?;
        Ok(entries.iter().any(|entry| {
            entry.payload.report_id == report_id && entry.payload.report_hash == report_hash
        }))
    }

    fn fetch_alerts_since(&mut self, cursor: Cursor) -> Result<(Vec<LedgerEntry>, Cursor)> {
        let entries = self.normalize_ledger()?;
        let total = entries.len();
        if cursor >= total {
            return Ok((Vec::new(), total));
        }
        Ok((entries[cursor..].to_vec(), total))
    }

    fn was_published(&mut self, report_id: &str) -> Result<bool> {
        FileLedger::was_published(self, report_id)
    }
}
