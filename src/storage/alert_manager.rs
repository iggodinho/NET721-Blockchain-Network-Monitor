// src/storage/alert_manager.rs
use crate::models::{ThreatReport, ThreatType, ThreatLevel};
use crate::blockchain::BlockchainConnector;
use serde_json;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use std::time::{Duration, SystemTime};
use std::sync::Arc;
use log::{info, warn};
use anyhow::Result;
use serde::Serialize;

pub struct AlertManager {
    alerts: HashMap<String, ThreatReport>,
    storage_path: String,
    last_alerts: HashMap<(ThreatType, String), SystemTime>,
    dedupe_window: Duration,
    index_path: String,
    aggregate_counts: HashMap<(ThreatType, String), usize>,
    blockchain_connector: Option<Arc<BlockchainConnector>>,
}

impl AlertManager {
    pub fn new_with_blockchain(
        storage_path: &str, 
        dedupe_window: Duration,
        blockchain_connector: Option<Arc<BlockchainConnector>>,
    ) -> Self {
        let mut manager = Self {
            alerts: HashMap::new(),
            storage_path: storage_path.to_string(),
            dedupe_window,
            last_alerts: HashMap::new(),
            index_path: format!("{}/index.json", storage_path),
            aggregate_counts: HashMap::new(),
            blockchain_connector,
        };

        let _ = manager.load_alerts();
        manager
    }

    pub fn new(storage_path: &str, dedupe_window: Duration) -> Self {
        Self::new_with_blockchain(storage_path, dedupe_window, None)
    }

    pub fn add_alert(&mut self, report: ThreatReport) -> Result<()> {
        if let Some(existing_id) = self.find_recent_alert_id(&report) {
            if let Some(existing) = self.alerts.get(&existing_id) {
                let mut aggregated = existing.clone();
                
                aggregated.events.extend(report.events.into_iter());
                
                let count = self
                    .aggregate_counts
                    .entry((aggregated.threat_type.clone(), aggregated.source_ip.clone()))
                    .or_insert(1);
                *count += 1;
                
                aggregated.description = format!(
                    "{} (aggregated {} times)",
                    aggregated.description,
                    *count
                );

                self.alerts.insert(existing_id.clone(), aggregated.clone());
                
                self.save_alert(&aggregated)?;
                self.update_index()?;
                
                info!(
                    "Aggregated alert {} for type {:?} and ip {}",
                    aggregated.id, aggregated.threat_type, aggregated.source_ip
                );
                
                self.publish_to_blockchain(&aggregated)?;
                
                return Ok(());
            }
        }

        self.alerts.insert(report.id.clone(), report.clone());

        self.save_alert(&report)?;
        self.update_index()?;

        info!("Alert stored: {}", report.id);
        
        self.publish_to_blockchain(&report)?;
        
        Ok(())
    }

    fn publish_to_blockchain(&self, report: &ThreatReport) -> Result<()> {
        if let Some(connector) = &self.blockchain_connector {
            match connector.submit_alert(report) {
                Ok(_) => info!("Alert {} published to blockchain", report.id),
                Err(e) => warn!("Failed to publish to blockchain: {}", e),
            }
        }
        Ok(())
    }

    pub fn get_alert(&self, alert_id: &str) -> Option<&ThreatReport> {
        self.alerts.get(alert_id)
    }

    pub fn get_all_alerts(&self) -> Vec<&ThreatReport> {
        self.alerts.values().collect()
    }

    pub fn get_alerts_by_ip(&self, ip: &str) -> Vec<&ThreatReport> {
        self.alerts
            .values()
            .filter(|alert| alert.source_ip == ip)
            .collect()
    }

    fn save_alert(&self, report: &ThreatReport) -> Result<()> {
        let file_path = format!("{}/{}.json", self.storage_path, report.id);
        let file = File::create(file_path)?;
        let mut writer = BufWriter::new(file);

        let json = serde_json::to_string_pretty(report)?;
        writer.write_all(json.as_bytes())?;

        Ok(())
    }

    fn load_alerts(&mut self) -> Result<()> {
        let path = Path::new(&self.storage_path);
        if !path.exists() {
            std::fs::create_dir_all(path)?;
            return Ok(());
        }

        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let path = entry.path();
            
            if path.file_name().and_then(|s| s.to_str()) == Some("index.json") {
                continue;
            }
            
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                match File::open(&path) {
                    Ok(file) => {
                        let reader = BufReader::new(file);
                        match serde_json::from_reader(reader) {
                            Ok(report) => {
                                let report: ThreatReport = report;
                                self.alerts.insert(report.id.clone(), report);
                            }
                            Err(e) => {
                                eprintln!("Failed to parse alert file {}: {}", path.display(), e);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Failed to open alert file {}: {}", path.display(), e);
                    }
                }
            }
        }

        info!("Loaded {} alerts from storage", self.alerts.len());
        self.update_index()?;
        Ok(())
    }

    pub fn export_alerts_json(&self) -> Result<String> {
        let alerts: Vec<&ThreatReport> = self.get_all_alerts();
        let json = serde_json::to_string_pretty(&alerts)?;
        Ok(json)
    }

    fn find_recent_alert_id(&mut self, report: &ThreatReport) -> Option<String> {
        let key = (report.threat_type.clone(), report.source_ip.clone());
        let now = SystemTime::now();
        
        match self.last_alerts.get(&key) {
            Some(ts)
                if now.duration_since(*ts).unwrap_or(Duration::from_secs(0))
                    < self.dedupe_window =>
            {
                self.last_alerts.insert(key.clone(), now);
                self.alerts
                    .values()
                    .find(|a| {
                        a.threat_type == report.threat_type && a.source_ip == report.source_ip
                    })
                    .map(|a| a.id.clone())
            }
            _ => {
                self.last_alerts.insert(key, now);
                None
            }
        }
    }

    fn update_index(&self) -> Result<()> {
        let mut summaries: Vec<AlertSummary> = self
            .alerts
            .values()
            .map(|a| AlertSummary {
                id: a.id.clone(),
                threat_type: a.threat_type.clone(),
                threat_level: a.threat_level.clone(),
                source_ip: a.source_ip.clone(),
                timestamp: a.timestamp,
            })
            .collect();
        
        summaries.sort_by_key(|s| s.timestamp);
        
        let file = File::create(&self.index_path)?;
        let mut writer = BufWriter::new(file);
        let json = serde_json::to_string_pretty(&summaries)?;
        writer.write_all(json.as_bytes())?;
        
        Ok(())
    }

    pub fn verify_on_blockchain(&self, alert_id: &str) -> bool {
        if let Some(connector) = &self.blockchain_connector {
            connector.verify_alert_on_chain(alert_id)
        } else {
            false
        }
    }

    pub fn get_blockchain_info(&self) -> Option<crate::blockchain::ChainInfo> {
        self.blockchain_connector
            .as_ref()
            .map(|connector| connector.get_chain_info())
    }
}

#[derive(Debug, Clone, Serialize)]
struct AlertSummary {
    id: String,
    threat_type: ThreatType,
    threat_level: ThreatLevel,
    source_ip: String,
    timestamp: chrono::DateTime<chrono::Utc>,
}