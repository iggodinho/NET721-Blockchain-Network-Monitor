// src/blockchain/connector.rs
use super::Blockchain;
use crate::models::ThreatReport;
use crate::ledger::OnChainAlert;
use log::{info, warn};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use std::collections::HashSet;

#[derive(Clone)]
pub struct BlockchainConnector {
    blockchain: Arc<Mutex<Blockchain>>,
    pending_alerts: Arc<Mutex<HashSet<String>>>,
    running: Arc<std::sync::atomic::AtomicBool>,
}

impl BlockchainConnector {
    pub fn new(blockchain_path: &str, difficulty: usize) -> Self {
        let blockchain = Blockchain::new(blockchain_path, difficulty);
        
        Self {
            blockchain: Arc::new(Mutex::new(blockchain)),
            pending_alerts: Arc::new(Mutex::new(HashSet::new())),
            running: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub fn start_background_publisher(&self) {
        self.running.store(true, std::sync::atomic::Ordering::SeqCst);
        
        let pending_clone = self.pending_alerts.clone();
        let running_clone = self.running.clone();
        
        thread::spawn(move || {
            info!("Blockchain publisher thread started");
            
            while running_clone.load(std::sync::atomic::Ordering::SeqCst) {
                let pending_list: Vec<String> = {
                    let pending = pending_clone.lock().unwrap();
                    pending.iter().cloned().collect()
                };
                
                for alert_id in pending_list {
                    info!("Would publish alert {} to blockchain", alert_id);
                    
                    let mut pending = pending_clone.lock().unwrap();
                    pending.remove(&alert_id);
                }
                
                thread::sleep(Duration::from_secs(5)); 
            }
            
            info!("Blockchain publisher thread stopped");
        });
    }

    pub fn stop(&self) {
        self.running.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn submit_alert(&self, report: &ThreatReport) -> Result<(), String> {
        let mut blockchain = self.blockchain.lock().unwrap();
        
        match blockchain.add_alert(report) {
            Ok(_) => {
                info!("Alert {} successfully published to blockchain", report.id);
                Ok(())
            }
            Err(e) => {
                let mut pending = self.pending_alerts.lock().unwrap();
                pending.insert(report.id.clone());
                warn!("Failed to publish alert {} to blockchain: {}. Added to pending queue.", report.id, e);
                Err(e)
            }
        }
    }

    pub fn verify_alert_on_chain(&self, alert_id: &str) -> bool {
        let blockchain = self.blockchain.lock().unwrap();
        blockchain.is_alert_published(alert_id)
    }

    pub fn submit_onchain_alert(&self, alert: &OnChainAlert) -> Result<String, String> {
        let mut blockchain = self.blockchain.lock().unwrap();
        blockchain.add_onchain_alert(alert)
    }

    pub fn get_chain_info(&self) -> ChainInfo {
        let blockchain = self.blockchain.lock().unwrap();
        
        ChainInfo {
            length: blockchain.get_chain_length(),
            last_block_hash: blockchain.get_last_block()
                .map(|b| b.hash.clone())
                .unwrap_or_default(),
            is_valid: blockchain.is_chain_valid(),
            pending_alerts: self.pending_alerts.lock().unwrap().len(),
        }
    }

    pub fn get_blockchain(&self) -> std::sync::MutexGuard<'_, Blockchain> {
        self.blockchain.lock().unwrap()
    }
}

#[derive(Debug, Clone)]
pub struct ChainInfo {
    pub length: usize,
    pub last_block_hash: String,
    pub is_valid: bool,
    pub pending_alerts: usize,
}
