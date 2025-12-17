use crate::blockchain::BlockchainConnector;
use crate::ledger::{Cursor, LedgerConnector, LedgerEntry, OnChainAlert};
use crate::models::ThreatType;
use anyhow::{anyhow, Result};
use std::sync::Arc;

/// Adapter to expose BlockchainConnector through the LedgerConnector trait.
pub struct ChainLedgerConnector {
    connector: Arc<BlockchainConnector>,
    chain_id: String,
}

impl ChainLedgerConnector {
    pub fn new(connector: Arc<BlockchainConnector>) -> Self {
        Self {
            connector,
            chain_id: "local-blockchain".to_string(),
        }
    }

    fn block_to_entry(&self, block: &crate::blockchain::Block) -> Option<LedgerEntry> {
        if block.index == 0 {
            // keep genesis as ledger genesis equivalent
        }

        let tt = match block.data.threat_type.as_str() {
            "Genesis" => Some(ThreatType::Genesis),
            "FailedLogin" => Some(ThreatType::FailedLogin),
            "PortScan" => Some(ThreatType::PortScan),
            "SuspiciousConnection" => Some(ThreatType::SuspiciousConnection),
            "MaliciousIP" => Some(ThreatType::MaliciousIP),
            "DDoSAttempt" => Some(ThreatType::DDoSAttempt),
            _ => None,
        };

        let payload = OnChainAlert {
            entry_id: block.hash.clone(),
            report_id: block.data.alert_id.clone(),
            report_hash: block.data.report_hash.clone(),
            agent_id: block.data.agent_id.clone(),
            timestamp: block.data.timestamp.unwrap_or(block.timestamp),
            threat_type: tt,
            source_ip: Some(block.data.source_ip.clone()),
            agent_pubkey_hash: None,
        };

        Some(LedgerEntry {
            ledger_version: 1,
            hash_alg: "sha256".to_string(),
            encoding: "base64".to_string(),
            chain_id: self.chain_id.clone(),
            payload,
            prev_entry_hash: block.previous_hash.clone(),
            entry_hash: block.hash.clone(),
            entry_sig: None,
        })
    }
}

impl LedgerConnector for ChainLedgerConnector {
    fn publish_alert(&mut self, alert: &OnChainAlert) -> Result<String> {
        self.connector
            .submit_onchain_alert(alert)
            .map_err(|e| anyhow!(e))
    }

    fn verify_alert(&mut self, report_id: &str, report_hash: &str) -> Result<bool> {
        let chain = self.connector.get_blockchain();
        Ok(chain
            .chain
            .iter()
            .any(|b| b.data.alert_id == report_id && b.data.report_hash == report_hash))
    }

    fn fetch_alerts_since(&mut self, cursor: Cursor) -> Result<(Vec<LedgerEntry>, Cursor)> {
        let chain = self.connector.get_blockchain();
        let total = chain.chain.len();
        if cursor >= total {
            return Ok((Vec::new(), total));
        }

        let entries: Vec<LedgerEntry> = chain
            .chain
            .iter()
            .skip(cursor)
            .filter_map(|b| self.block_to_entry(b))
            .collect();
        Ok((entries, total))
    }

    fn was_published(&mut self, report_id: &str) -> Result<bool> {
        let chain = self.connector.get_blockchain();
        Ok(chain.is_alert_published(report_id))
    }
}
