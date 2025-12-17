// src/agent/threat_detector.rs
use crate::agent::ThreatIndicator;
use crate::crypto::CryptoManager;
use crate::models::{NetworkEvent, ThreatLevel, ThreatReport, ThreatType};
use anyhow::Result;
use base64::{Engine as _, engine::general_purpose};
use log::info;
use std::path::Path;

pub struct ThreatDetector {
    crypto_manager: CryptoManager,
    agent_id: String,
}

impl ThreatDetector {
    pub fn new(agent_id: String, key_path: &Path) -> Result<Self> {
        let mut crypto_manager = CryptoManager::new();
        crypto_manager.load_or_generate_keypair(key_path)?;

        Ok(Self {
            crypto_manager,
            agent_id,
        })
    }

    pub fn create_threat_report(
        &self,
        threat_type: ThreatType,
        threat_level: ThreatLevel,
        description: String,
        source_ip: String,
        events: Vec<NetworkEvent>,
    ) -> Result<ThreatReport> {
        let mut report = ThreatReport::new(
            threat_type,
            threat_level,
            description,
            source_ip,
            events,
            self.agent_id.clone(),
        );

        if let Some(pk) = self.crypto_manager.get_public_key() {
            report.agent_public_key = Some(general_purpose::STANDARD.encode(pk));
        }

        let signing_bytes = report.signing_bytes()?;
        report.hash = CryptoManager::compute_hash(&signing_bytes);

        report.signature = self.crypto_manager.sign_data(&signing_bytes)?;

        info!(
            "Created threat report: {} for IP: {}",
            report.id, report.source_ip
        );
        Ok(report)
    }

    pub fn create_report_from_threat_indicator(
        &self,
        indicator: &ThreatIndicator,
        events: Vec<NetworkEvent>,
    ) -> Result<ThreatReport> {
        let (threat_type, threat_level, description) = match indicator {
            ThreatIndicator::FailedLogin(ip) => (
                ThreatType::FailedLogin,
                ThreatLevel::High,
                format!("Multiple failed login attempts from {}", ip),
            ),
            ThreatIndicator::PortScan(ip) => (
                ThreatType::PortScan,
                ThreatLevel::Medium,
                format!("Port scanning activity detected from {}", ip),
            ),
            ThreatIndicator::SuspiciousConnection(ip) => (
                ThreatType::SuspiciousConnection,
                ThreatLevel::Low,
                format!("Suspicious connection pattern from {}", ip),
            ),
            ThreatIndicator::DDoSAttempt(ip) => (
                ThreatType::DDoSAttempt,
                ThreatLevel::Critical,
                format!("Potential DDoS attack from {}", ip),
            ),
        };

        self.create_threat_report(
            threat_type,
            threat_level,
            description,
            indicator.get_ip().to_string(),
            events,
        )
    }

    pub fn get_agent_id(&self) -> &str {
        &self.agent_id
    }
}
