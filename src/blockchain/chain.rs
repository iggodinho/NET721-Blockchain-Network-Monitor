// src/blockchain/chain.rs
use crate::models::ThreatReport;
use crate::ledger::OnChainAlert;
use crate::models::ThreatType;
use super::block::{Block, BlockData};
use std::fs;
use std::path::Path;
use log::{info, error};

pub struct Blockchain {
    pub chain: Vec<Block>,
    difficulty: usize,
    storage_path: String,
}

impl Blockchain {
    pub fn new(storage_path: &str, difficulty: usize) -> Self {
        let mut blockchain = Self {
            chain: Vec::new(),
            difficulty,
            storage_path: storage_path.to_string(),
        };
        
        if let Err(e) = blockchain.load_chain() {
            error!("Failed to load blockchain: {}. Creating genesis block.", e);
            blockchain.create_genesis_block();
        }
        
        blockchain
    }

    fn create_genesis_block(&mut self) {
        let genesis_data = BlockData {
            alert_id: "genesis".to_string(),
            threat_type: "Genesis".to_string(),
            threat_level: "None".to_string(),
            source_ip: "0.0.0.0".to_string(),
            agent_id: "system".to_string(),
            report_hash: "0".repeat(64),
            timestamp: None,
        };
        
        let genesis_block = Block::new(0, "0".repeat(64), genesis_data);
        self.chain.push(genesis_block);
        
        if let Err(e) = self.save_chain() {
            error!("Failed to save genesis block: {}", e);
        }
    }

    pub fn add_alert(&mut self, report: &ThreatReport) -> Result<(), String> {
        if self.is_alert_published(&report.id) {
            return Err(format!("Alert {} already published", report.id));
        }
        
        let previous_block = self.chain.last().unwrap();
        
        let block_data = BlockData {
            alert_id: report.id.clone(),
            threat_type: format!("{:?}", report.threat_type),
            threat_level: format!("{:?}", report.threat_level),
            source_ip: report.source_ip.clone(),
            agent_id: report.agent_id.clone(),
            report_hash: report.hash.clone(),
            timestamp: Some(report.timestamp),
        };
        
        let mut new_block = Block::new(
            self.chain.len() as u64,
            previous_block.hash.clone(),
            block_data,
        );
        
        new_block.mine_block(self.difficulty);
        
        if new_block.is_valid(previous_block, self.difficulty) {
            self.chain.push(new_block);
            
            if let Err(e) = self.save_chain() {
                error!("Failed to save blockchain: {}", e);
                return Err(e.to_string());
            }
            
            info!("Alert {} published to blockchain at block {}", 
                  report.id, self.chain.len() - 1);
            Ok(())
        } else {
            Err("Invalid block generated".to_string())
        }
    }

    pub fn add_onchain_alert(&mut self, alert: &OnChainAlert) -> Result<String, String> {
        if self.is_alert_published(&alert.report_id) {
            return Err(format!("Alert {} already published", alert.report_id));
        }

        let previous_block = self.chain.last().unwrap();
        let threat = alert
            .threat_type
            .clone()
            .unwrap_or(ThreatType::SuspiciousConnection);

        let block_data = BlockData {
            alert_id: alert.report_id.clone(),
            threat_type: format!("{:?}", threat),
            threat_level: "Unknown".to_string(),
            source_ip: alert.source_ip.clone().unwrap_or_else(|| "unknown".to_string()),
            agent_id: alert.agent_id.clone(),
            report_hash: alert.report_hash.clone(),
            timestamp: Some(alert.timestamp),
        };

        let mut new_block = Block::new(
            self.chain.len() as u64,
            previous_block.hash.clone(),
            block_data,
        );

        new_block.mine_block(self.difficulty);

        if new_block.is_valid(previous_block, self.difficulty) {
            let hash = new_block.hash.clone();
            self.chain.push(new_block);

            if let Err(e) = self.save_chain() {
                error!("Failed to save blockchain: {}", e);
                return Err(e.to_string());
            }

            info!(
                "On-chain alert {} published at block {}",
                alert.report_id,
                self.chain.len() - 1
            );
            Ok(hash)
        } else {
            Err("Invalid block generated".to_string())
        }
    }

    fn save_chain(&self) -> std::io::Result<()> {
        let path = Path::new(&self.storage_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        
        let chain_json = serde_json::to_string_pretty(&self.chain)?;
        fs::write(path, chain_json)?;
        Ok(())
    }

    fn load_chain(&mut self) -> std::io::Result<()> {
        let path = Path::new(&self.storage_path);
        if !path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "Blockchain file not found",
            ));
        }
        
        let chain_json = fs::read_to_string(path)?;
        self.chain = serde_json::from_str(&chain_json)?;
        
        if !self.is_chain_valid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Invalid blockchain loaded",
            ));
        }
        
        info!("Loaded blockchain with {} blocks", self.chain.len());
        Ok(())
    }

    pub fn is_chain_valid(&self) -> bool {
        for i in 1..self.chain.len() {
            let current_block = &self.chain[i];
            let previous_block = &self.chain[i - 1];
            
            if !current_block.is_valid(previous_block, self.difficulty) {
                return false;
            }
        }
        true
    }

    pub fn is_alert_published(&self, alert_id: &str) -> bool {
        self.chain.iter().any(|block| block.data.alert_id == alert_id)
    }

    pub fn get_alert_verification(&self, alert_id: &str) -> Option<&Block> {
        self.chain.iter().find(|block| block.data.alert_id == alert_id)
    }

    pub fn get_last_block(&self) -> Option<&Block> {
        self.chain.last()
    }

    pub fn get_chain_length(&self) -> usize {
        self.chain.len()
    }
}
