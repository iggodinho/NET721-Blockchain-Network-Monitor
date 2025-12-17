// src/models/threat_report.rs
use crate::crypto::CryptoManager;
use anyhow::Result;
use base64::{Engine as _, engine::general_purpose};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum ThreatLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum ThreatType {
    Genesis,
    FailedLogin,
    PortScan,
    SuspiciousConnection,
    MaliciousIP,
    DDoSAttempt,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "UPPERCASE")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Icmp => "ICMP",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub source_ip: String,
    pub destination_ip: String,
    pub source_port: u16,
    pub destination_port: u16,
    pub protocol: Protocol,
    pub timestamp: DateTime<Utc>,
    pub payload_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatReport {
    pub id: String,
    pub threat_type: ThreatType,
    pub threat_level: ThreatLevel,
    pub description: String,
    pub source_ip: String,
    pub events: Vec<NetworkEvent>,
    pub timestamp: DateTime<Utc>,
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_public_key: Option<String>,
    pub hash: String,
    pub signature: String,
}

impl ThreatReport {
    pub fn new(
        threat_type: ThreatType,
        threat_level: ThreatLevel,
        description: String,
        source_ip: String,
        events: Vec<NetworkEvent>,
        agent_id: String,
    ) -> Self {
        let timestamp = Utc::now();
        let id = format!("{}-{}", agent_id, Uuid::new_v4());

        Self {
            id,
            threat_type,
            threat_level,
            description,
            source_ip,
            events,
            timestamp,
            agent_id,
            agent_public_key: None,
            hash: String::new(),
            signature: String::new(),
        }
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let mut clone = self.clone();
        clone.hash.clear();
        clone.signature.clear();
        Ok(serde_json::to_vec(&clone)?)
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    pub fn from_json(json_str: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json_str)
    }

    pub fn verify(&self) -> Result<bool> {
        let signing_bytes = self.signing_bytes()?;
        let recomputed_hash = CryptoManager::compute_hash(&signing_bytes);
        if recomputed_hash != self.hash {
            return Ok(false);
        }

        let public_key_b64 = match &self.agent_public_key {
            Some(k) => k,
            None => return Ok(false),
        };

        let public_key = general_purpose::STANDARD
            .decode(public_key_b64)
            .map_err(|e| anyhow::anyhow!("Failed to decode public key: {:?}", e))?;

        let signature = general_purpose::STANDARD
            .decode(&self.signature)
            .map_err(|e| anyhow::anyhow!("Failed to decode signature: {:?}", e))?;

        CryptoManager::verify_signature(&public_key, &signing_bytes, &signature)
    }
}
