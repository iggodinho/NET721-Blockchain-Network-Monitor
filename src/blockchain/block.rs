// src/blockchain/block.rs
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Block {
    pub index: u64,
    pub timestamp: DateTime<Utc>,
    pub previous_hash: String,
    pub hash: String,
    pub data: BlockData,
    pub nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockData {
    pub alert_id: String,
    pub threat_type: String,
    pub threat_level: String,
    pub source_ip: String,
    pub agent_id: String,
    pub report_hash: String,  // Hash of the original ThreatReport
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub timestamp: Option<DateTime<Utc>>,
}

impl Block {
    pub fn new(
        index: u64,
        previous_hash: String,
        data: BlockData,
    ) -> Self {
        let timestamp = Utc::now();
        let mut block = Self {
            index,
            timestamp,
            previous_hash,
            hash: String::new(),
            data,
            nonce: 0,
        };
        block.hash = block.calculate_hash();
        block
    }

    pub fn calculate_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.index.to_string());
        hasher.update(self.timestamp.to_rfc3339());
        hasher.update(&self.previous_hash);
        hasher.update(serde_json::to_string(&self.data).unwrap());
        hasher.update(self.nonce.to_string());
        format!("{:x}", hasher.finalize())
    }

    pub fn mine_block(&mut self, difficulty: usize) {
        let prefix = "0".repeat(difficulty);
        
        while !self.hash.starts_with(&prefix) {
            self.nonce += 1;
            self.hash = self.calculate_hash();
        }
    }

    pub fn is_valid(&self, previous_block: &Block, difficulty: usize) -> bool {
        if self.previous_hash != previous_block.hash {
            return false;
        }
        
        if self.hash != self.calculate_hash() {
            return false;
        }
        
        let prefix = "0".repeat(difficulty);
        if !self.hash.starts_with(&prefix) {
            return false;
        }
        
        true
    }
}
