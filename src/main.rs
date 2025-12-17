// src/main.rs
use anyhow::Result;
use clap::{Parser, Subcommand};
use log::{info, warn};
use std::fs;
use std::path::Path;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use threat_detector::{
    AlertManager, AppSettings, AuditLogger, ConfirmedAlert, CryptoManager, DetectionResult,
    FileLedger, LedgerConnector, LedgerEntry, MonitorConfig, NetworkMonitor, OnChainAlert,
    Responder, ThreatDetector, ThreatReport, verify_entry_with_report,
};
use threat_detector::NetworkEvent;
use threat_detector::blockchain::{BlockchainConnector, ChainLedgerConnector};
use threat_detector::simulation::{ConnectionSimulator, SimulationConfig};
use uuid::Uuid;

#[derive(Parser)]
#[command(author, version, about = "Threat detection agent")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the agent in simulation mode
    Run {
        /// Optional duration in seconds (overrides config), 0 means until Ctrl+C
        #[arg(long)]
        duration: Option<u64>,
    },
    /// List stored alert IDs with basic info
    ListAlerts,
    /// Export all alerts as JSON
    Export,
    /// Verify hash + signature of an alert by ID
    Verify { id: String },
    /// Show current alert index stats (count)
    Stats,
    /// Manually publish an alert by ID to the active ledger backend
    Publish { id: String },
    /// Force a one-off sync cycle (fetch/validate/confirm)
    Sync,
    /// List confirmed alerts
    Confirmations,
    /// Show blocklist entries
    Blocklist,
    /// Show status (counts, cursor, last sync)
    Status,
    /// Blockchain commands
    #[command(subcommand)]
    Blockchain(BlockchainCommands), 
}

#[derive(Subcommand)]
enum BlockchainCommands {
    /// Show blockchain information
    Info,
    /// Verify if an alert is on the blockchain
    Verify { id: String },
    /// Show all blocks in the chain
    Show,
    /// Validate the entire blockchain
    Validate,
    /// Show pending alerts to be published
    Pending,
    /// Wipe the blockchain and start fresh
    Wipe,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let settings = AppSettings::load()?;

    match cli.command {
        Commands::Run { duration } => {
            env_logger::init();
            run_agent(settings, duration)?;
        }
        Commands::ListAlerts => list_alerts(&settings)?,
        Commands::Export => export_alerts(&settings)?,
        Commands::Verify { id } => verify_alert(&settings, &id)?,
        Commands::Stats => stats_alerts(&settings)?,
        Commands::Publish { id } => publish_one(&settings, &id)?,
        Commands::Sync => sync_once(&settings, None, None, None)?,
        Commands::Confirmations => show_confirmations(&settings)?,
        Commands::Blocklist => show_blocklist(&settings)?,
        Commands::Status => show_status(&settings)?,
        Commands::Blockchain(cmd) => handle_blockchain_command(&settings, cmd)?,
    }

    Ok(())
}

fn handle_blockchain_command(settings: &AppSettings, cmd: BlockchainCommands) -> Result<()> {
    let blockchain_connector = if settings.blockchain.publish_enabled {
        Some(Arc::new(BlockchainConnector::new(
            &settings.blockchain.chain_path,
            settings.blockchain.difficulty,
        )))
    } else {
        println!("Blockchain publishing is disabled in settings");
        return Ok(());
    };

    match cmd {
        BlockchainCommands::Info => {
            if let Some(connector) = blockchain_connector {
                let info = connector.get_chain_info();
                println!("=== Blockchain Information ===");
                println!("Chain length: {}", info.length);
                println!("Last block hash: {}", info.last_block_hash);
                println!("Chain valid: {}", info.is_valid);
                println!("Pending alerts: {}", info.pending_alerts);
                println!("Difficulty: {}", settings.blockchain.difficulty);
            }
        }
        BlockchainCommands::Verify { id } => {
            let manager = AlertManager::new_with_blockchain(
                &settings.storage.alerts_directory,
                Duration::from_secs(settings.dedupe.window_seconds),
                blockchain_connector,
            );
            
            if manager.verify_on_blockchain(&id) {
                println!("✅ Alert {} is verified on the blockchain", id);
            } else {
                println!("❌ Alert {} is NOT found on the blockchain", id);
            }
        }
        BlockchainCommands::Show => {
            if let Some(connector) = blockchain_connector {
                let blockchain = connector.get_blockchain();
                println!("=== Blockchain ({} blocks) ===", blockchain.get_chain_length());
                
                for (i, block) in blockchain.chain.iter().enumerate() {
                    println!("\n--- Block {} ---", i);
                    println!("Index: {}", block.index);
                    println!("Timestamp: {}", block.timestamp);
                    println!("Hash: {}", block.hash);
                    println!("Previous Hash: {}", block.previous_hash);
                    println!("Nonce: {}", block.nonce);
                    println!("Data:");
                    println!("  Alert ID: {}", block.data.alert_id);
                    println!("  Threat Type: {}", block.data.threat_type);
                    println!("  Source IP: {}", block.data.source_ip);
                    println!("  Report Hash: {}", block.data.report_hash);
                }
            }
        }
        BlockchainCommands::Validate => {
            if let Some(connector) = blockchain_connector {
                let blockchain = connector.get_blockchain();
                
                if blockchain.is_chain_valid() {
                    println!("✅ Blockchain is valid");
                } else {
                    println!("❌ Blockchain is INVALID");
                }
                
                println!("Chain length: {}", blockchain.get_chain_length());
            }
        }
        BlockchainCommands::Pending => {
            if let Some(connector) = blockchain_connector {
                let info = connector.get_chain_info();
                println!("Pending alerts to publish: {}", info.pending_alerts);
            }
        }
        BlockchainCommands::Wipe => {
            use std::fs;
            let chain_path = &settings.blockchain.chain_path;
            
            if std::path::Path::new(chain_path).exists() {
                fs::remove_file(chain_path)?;
                println!("🗑️  Blockchain file deleted: {}", chain_path);
            } else {
                println!("ℹ️  No blockchain file found at: {}", chain_path);
            }
            
            // init new blockchain from genesis block
            let connector = BlockchainConnector::new(
                chain_path,
                settings.blockchain.difficulty,
            );
            
            let info = connector.get_chain_info();
            println!("✨ New blockchain initialized with genesis block");
            println!("Chain length: {}", info.length);
            println!("Genesis hash: {}", info.last_block_hash);
        }
    }
    
    Ok(())
}

#[derive(Default, Debug)]
struct Metrics {
    events_processed: u64,
    threats_detected: u64,
    alerts_stored: u64,
    total_latency_ms: u128,
    latency_samples: u64,
}

impl Metrics {
    fn avg_latency_ms(&self) -> f64 {
        if self.latency_samples == 0 {
            0.0
        } else {
            self.total_latency_ms as f64 / self.latency_samples as f64
        }
    }
}

fn run_agent(settings: AppSettings, duration_override: Option<u64>) -> Result<()> {
    info!("Starting Threat Detection System");

    let running = Arc::new(AtomicBool::new(true));
    let run_duration = duration_override.unwrap_or(settings.run.duration_seconds);
    let metrics = Arc::new(Mutex::new(Metrics::default()));
    let audit = Arc::new(AuditLogger::new(&settings.logging.audit_path)?);
    let detector = Arc::new(ThreatDetector::new(
        settings.agent.id.clone(),
        std::path::Path::new(&settings.crypto.key_path),
    )?);
    let monitor_cfg = MonitorConfig::from_settings(&settings.monitoring);
    let monitor = Arc::new(Mutex::new(NetworkMonitor::new(monitor_cfg)));
    
    let blockchain_connector: Option<Arc<BlockchainConnector>> =
        if settings.blockchain.publish_enabled {
            let connector = Arc::new(BlockchainConnector::new(
                &settings.blockchain.chain_path,
                settings.blockchain.difficulty,
            ));

            connector.start_background_publisher();
            info!(
                "Blockchain publisher started with difficulty: {}",
                settings.blockchain.difficulty
            );
            Some(connector)
        } else {
            info!("Blockchain publishing is disabled");
            None
        };

    let ledger: Arc<Mutex<Box<dyn LedgerConnector>>> =
        if let Some(bc) = blockchain_connector.clone() {
            Arc::new(Mutex::new(Box::new(ChainLedgerConnector::new(bc))))
        } else {
            Arc::new(Mutex::new(Box::new(FileLedger::with_signer(
                &settings.ledger.file_path,
                &settings.agent.id,
                Path::new(&settings.crypto.key_path),
            )?)))
        };

    let ledger_cursor = Arc::new(Mutex::new(load_cursor(&settings.ledger.cursor_path)));
    let responder = Arc::new(Responder::new(
        &settings.responder.blocklist_path,
        settings.responder.apply,
        settings
            .responder
            .apply_command
            .clone()
            .filter(|s| !s.is_empty()),
        Some(audit.clone()),
    ));

    let alert_manager = Arc::new(Mutex::new(AlertManager::new_with_blockchain(
        &settings.storage.alerts_directory,
        Duration::from_secs(settings.dedupe.window_seconds),
        blockchain_connector.clone(),
    )));
    let shared_reports_path = settings.ledger.shared_reports_path.clone();

    create_initial_alerts(&detector, &alert_manager)?;

    {
        let running = running.clone();
        ctrlc::set_handler(move || {
            running.store(false, Ordering::SeqCst);
        })
        .expect("Failed to set Ctrl+C handler");
    }

    // Hard timeout: stop after run_duration even if other loops misbehave.
    if run_duration > 0 {
        let running_timeout = running.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(run_duration));
            running_timeout.store(false, Ordering::SeqCst);
            info!("Run duration elapsed ({}s); initiating shutdown", run_duration);
            // If something misbehaves and keeps the process alive, force-exit after a grace period.
            thread::sleep(Duration::from_secs(5));
            warn!("Forcing shutdown after timeout grace period");
            process::exit(0);
        });
    }

    let detector_clone = detector.clone();
    let monitor_clone = monitor.clone();
    let alert_manager_clone = alert_manager.clone();
    let metrics_clone = metrics.clone();
    let ledger_clone = ledger.clone();
    let ledger_cursor_clone = ledger_cursor.clone();
    let audit_clone = audit.clone();
    let agent_id = settings.agent.id.clone();
    let cursor_path_publish = settings.ledger.cursor_path.clone();

    let sim_cfg = SimulationConfig {
        sleep_ms_min: settings.simulation.sleep_ms_min,
        sleep_ms_max: settings.simulation.sleep_ms_max,
        background_flows_min: settings.simulation.background_flows_min,
        background_flows_max: settings.simulation.background_flows_max,
        prob_port_scan: settings.simulation.prob_port_scan,
        prob_bruteforce: settings.simulation.prob_bruteforce,
        prob_ddos: settings.simulation.prob_ddos,
    };

    let simulator = Arc::new(Mutex::new(ConnectionSimulator::new(sim_cfg)));
    let simulator_clone = simulator.clone();

    let simulation_handle = thread::spawn(move || {
        let callback = move |event: NetworkEvent| {
            {
                let mut m = metrics_clone.lock().unwrap();
                m.events_processed += 1;
            }

            let detections: Vec<DetectionResult> = {
                let mut monitor_guard = monitor_clone.lock().unwrap();
                monitor_guard.process_event(event.clone())
            };

            if !detections.is_empty() {
                let mut m = metrics_clone.lock().unwrap();
                m.threats_detected += detections.len() as u64;
            }

            for detection in detections {
                info!("Threat detected: {}", detection.indicator.get_description());

                if let Ok(report) = detector_clone.create_report_from_threat_indicator(
                    &detection.indicator,
                    detection.evidence.clone(),
                ) {
                    let mut alert_guard = alert_manager_clone.lock().unwrap();
                    if let Err(e) = alert_guard.add_alert(report.clone()) {
                        warn!("Failed to add alert: {}", e);
                    } else {
                        audit_clone.log(
                            "alert_stored",
                            &serde_json::json!({
                                "id": report.id,
                                "threat_type": format!("{:?}", report.threat_type),
                                "source_ip": report.source_ip,
                            }),
                        );
                        if let Err(e) = save_shared_report(&report, &shared_reports_path) {
                            warn!("Failed to write shared report: {}", e);
                        }
                        // publish to ledger (best effort)
                        if let Some(alert) = make_on_chain_alert(&report, &agent_id) {
                            let mut ledger_guard = ledger_clone.lock().unwrap();
                            if let Ok(already) = ledger_guard.was_published(&alert.report_id) {
                                if already {
                                    // skip duplicate publishes
                                } else {
                                    match ledger_guard.publish_alert(&alert) {
                                        Ok(entry_hash) => {
                                            audit_clone.log(
                                                "ledger_publish",
                                                &serde_json::json!({
                                                    "report_id": alert.report_id,
                                                    "entry_hash": entry_hash,
                                                }),
                                            );
                                            let mut cursor_guard = ledger_cursor_clone.lock().unwrap();
                                            *cursor_guard += 1;
                                            let _ = save_cursor(*cursor_guard, &cursor_path_publish);
                                        }
                                        Err(err) => warn!("Failed to publish to ledger: {}", err),
                                    }
                                }
                            } else {
                                match ledger_guard.publish_alert(&alert) {
                                    Ok(entry_hash) => {
                                        audit_clone.log(
                                            "ledger_publish",
                                            &serde_json::json!({
                                                "report_id": alert.report_id,
                                                "entry_hash": entry_hash,
                                            }),
                                        );
                                        let mut cursor_guard = ledger_cursor_clone.lock().unwrap();
                                        *cursor_guard += 1;
                                        let _ = save_cursor(*cursor_guard, &cursor_path_publish);
                                    }
                                    Err(err) => warn!("Failed to publish to ledger: {}", err),
                                }
                            }
                        }

                        if !detection.evidence.is_empty() {
                            let now = chrono::Utc::now();
                            let latency_ms = detection
                                .evidence
                                .iter()
                                .map(|ev| {
                                    let delta = now.signed_duration_since(ev.timestamp);
                                    delta.num_milliseconds().max(0)
                                })
                                .min()
                                .unwrap_or(0);
                            let mut m = metrics_clone.lock().unwrap();
                            m.alerts_stored += 1;
                            m.total_latency_ms += latency_ms as u128;
                            m.latency_samples += 1;
                        }
                    }
                }
            }
        };

        let mut sim_guard = simulator_clone.lock().unwrap();
        sim_guard.start_simulation(Box::new(callback));
    });

    let monitor_stats = monitor.clone();
    let alert_manager_stats = alert_manager.clone();
    let running_stats = running.clone();
    let metrics_stats = metrics.clone();
    let ledger_stats = ledger.clone();
    let ledger_cursor_stats = ledger_cursor.clone();
    let sync_interval = settings.ledger.sync_interval_seconds;
    let confirmed_path = settings.ledger.confirmed_path.clone();
    let cache_path = settings.ledger.cache_path.clone();
    let cursor_path = settings.ledger.cursor_path.clone();
    let last_sync_path = settings.ledger.last_sync_path.clone();
    let consensus_k = settings.ledger.consensus_k;
    let consensus_window = settings.ledger.consensus_window_seconds;
    let local_alerts_path = settings.storage.alerts_directory.clone();
    let shared_reports_path_sync = settings.ledger.shared_reports_path.clone();
    let audit_stats = audit.clone();
    let responder_stats = responder.clone();

    let stats_handle = thread::spawn(move || {
        let start = std::time::Instant::now();
        let mut i: u32 = 0;
        while running_stats.load(Ordering::SeqCst) {
            let loop_start = Instant::now();
            i += 1;
            thread::sleep(Duration::from_secs(3));

            {
                let mut monitor_guard = monitor_stats.lock().unwrap();
                monitor_guard.cleanup_old_events();

                let stats = monitor_guard.get_statistics();
                let m = metrics_stats.lock().unwrap();
                let elapsed_ms = loop_start.elapsed().as_millis().max(1) as f64;
                let events_rate = (m.events_processed as f64) / (elapsed_ms / 1000.0);
                let threats_rate = (m.threats_detected as f64) / (elapsed_ms / 1000.0);
                
                let blockchain_info = {
                    let alert_guard = alert_manager_stats.lock().unwrap();
                    alert_guard.get_blockchain_info()
                };
                
                let blockchain_status = if let Some(info) = blockchain_info {
                    format!(" | blockchain: blocks={}, pending={}", info.length, info.pending_alerts)
                } else {
                    String::new()
                };
                
                info!(
                    "Network Statistics - Cycle {}: {:?} | metrics: events={}, threats={}, alerts={}, avg_latency_ms={:.2}, events_rate/s={:.2}, threats_rate/s={:.2}{}",
                    i + 1,
                    stats,
                    m.events_processed,
                    m.threats_detected,
                    m.alerts_stored,
                    m.avg_latency_ms(),
                    events_rate,
                    threats_rate,
                    blockchain_status,
                );
            }

            if i % 4 == 0 {
                let alert_guard = alert_manager_stats.lock().unwrap();
                if let Ok(json_alerts) = alert_guard.export_alerts_json() {
                    if !json_alerts.is_empty() && json_alerts != "[]" {
                        info!("Current alerts: {}", json_alerts);
                    }
                }
            }

            if run_duration > 0 && start.elapsed() >= Duration::from_secs(run_duration) {
                running_stats.store(false, Ordering::SeqCst);
            }

            // ledger sync every sync_interval seconds
            if i % (sync_interval as u32 / 3).max(1) == 0 {
                let cursor = *ledger_cursor_stats.lock().unwrap();
                let entries = {
                    let mut ledger_guard = ledger_stats.lock().unwrap();
                    ledger_guard
                        .fetch_alerts_since(cursor)
                        .unwrap_or((Vec::new(), cursor))
                };
                if !entries.0.is_empty() {
                    // Validate new entries by fetching reports from local/shared store.
                    let validated = validate_entries_with_reports(
                        &entries.0,
                        &local_alerts_path,
                        &shared_reports_path_sync,
                    );
                    if !validated.is_empty() {
                        info!(
                            "Ledger sync pulled {} entries ({} validated)",
                            entries.0.len(),
                            validated.len()
                        );
                        let mut cursor_guard = ledger_cursor_stats.lock().unwrap();
                        *cursor_guard = entries.1;
                        let _ = save_cursor(*cursor_guard, &cursor_path);
                        // merge into cache and update confirmed using validated entries only
                        let cache_entries =
                            merge_cache(&cache_path, &validated).unwrap_or_default();
                        let previous_confirmed = load_confirmed(&confirmed_path);
                        let confirmed =
                            compute_confirmed(&cache_entries, consensus_k, consensus_window);
                        let new_confirmed = diff_confirmed(&previous_confirmed, &confirmed);
                        if let Err(err) = responder_stats.handle_confirmed(&new_confirmed) {
                            warn!("Responder failed: {}", err);
                        }
                        if !new_confirmed.is_empty() {
                            audit_stats.log("confirmed", &new_confirmed);
                        }
                        let _ = save_confirmed(&confirmed_path, &confirmed);
                        let _ = save_last_sync(&last_sync_path);
                    } else {
                        info!(
                            "Ledger sync pulled {} entries but none validated against reports",
                            entries.0.len()
                        );
                    }
                }
            }
        }
    });

    stats_handle.join().unwrap();

    // Stop blockchain background publisher before shutting down other workers.
    if let Some(connector) = &blockchain_connector {
        connector.stop();
    }

    info!("Stopping simulation...");
    {
        let mut sim_guard = simulator.lock().unwrap();
        sim_guard.stop_and_join();
    }

    simulation_handle.join().unwrap();

    {
        let monitor_guard = monitor.lock().unwrap();
        let stats = monitor_guard.get_statistics();
        info!("Final Network Statistics: {:?}", stats);
    }

    {
        let alert_guard = alert_manager.lock().unwrap();
        if let Ok(json_alerts) = alert_guard.export_alerts_json() {
            info!("Final alerts: {}", json_alerts);
        }
        info!("Total alerts stored: {}", alert_guard.get_all_alerts().len());
        
        if let Some(info) = alert_guard.get_blockchain_info() {
            info!("Blockchain: {} blocks, {} pending alerts", info.length, info.pending_alerts);
        }
    }

    info!("Threat detection system completed successfully");
    Ok(())
}

fn create_initial_alerts(
    detector: &ThreatDetector,
    alert_manager: &Arc<Mutex<AlertManager>>,
) -> Result<()> {
    let mut guard = alert_manager.lock().unwrap();

    let initial_alerts = vec![
        (
            "192.168.1.100",
            "FailedLogin",
            "Multiple failed SSH login attempts",
        ),
        (
            "203.0.113.50",
            "PortScan",
            "Port scanning activity detected",
        ),
        (
            "198.51.100.25",
            "DDoSAttempt",
            "Potential DDoS attack detected",
        ),
    ];

    for &(ip, threat_type, description) in &initial_alerts {
        let report = detector.create_threat_report(
            match threat_type {
                "FailedLogin" => threat_detector::ThreatType::FailedLogin,
                "PortScan" => threat_detector::ThreatType::PortScan,
                "DDoSAttempt" => threat_detector::ThreatType::DDoSAttempt,
                _ => threat_detector::ThreatType::SuspiciousConnection,
            },
            threat_detector::ThreatLevel::Medium,
            description.to_string(),
            ip.to_string(),
            Vec::new(),
        )?;

        guard.add_alert(report)?;
    }

    info!(
        "Created {} initial demonstration alerts",
        initial_alerts.len()
    );
    Ok(())
}

fn list_alerts(settings: &AppSettings) -> Result<()> {
    let manager = AlertManager::new(
        &settings.storage.alerts_directory,
        Duration::from_secs(settings.dedupe.window_seconds),
    );
    let alerts = manager.get_all_alerts();
    if alerts.is_empty() {
        println!("No alerts stored.");
        return Ok(());
    }

    for alert in alerts {
        println!(
            "{} | {:?} | {:?} | {}",
            alert.id, alert.threat_type, alert.threat_level, alert.source_ip
        );
    }
    Ok(())
}

fn export_alerts(settings: &AppSettings) -> Result<()> {
    let manager = AlertManager::new(
        &settings.storage.alerts_directory,
        Duration::from_secs(settings.dedupe.window_seconds),
    );
    let json = manager.export_alerts_json()?;
    println!("{}", json);
    Ok(())
}

fn verify_alert(settings: &AppSettings, id: &str) -> Result<()> {
    let manager = AlertManager::new(
        &settings.storage.alerts_directory,
        Duration::from_secs(settings.dedupe.window_seconds),
    );
    match manager.get_alert(id) {
        Some(alert) => {
            let valid = alert.verify()?;
            println!(
                "Alert {} verification: {}",
                id,
                if valid { "OK" } else { "FAILED" }
            );
        }
        None => println!("Alert {} not found", id),
    }
    Ok(())
}

fn stats_alerts(settings: &AppSettings) -> Result<()> {
    let manager = AlertManager::new(
        &settings.storage.alerts_directory,
        Duration::from_secs(settings.dedupe.window_seconds),
    );
    let alerts = manager.get_all_alerts();
    println!("Alerts stored: {}", alerts.len());
    Ok(())
}

fn make_ledger_connector(
    settings: &AppSettings,
    start_publisher: bool,
) -> (Option<Arc<BlockchainConnector>>, Box<dyn LedgerConnector>) {
    if settings.blockchain.publish_enabled {
        let connector = Arc::new(BlockchainConnector::new(
            &settings.blockchain.chain_path,
            settings.blockchain.difficulty,
        ));
        if start_publisher {
            connector.start_background_publisher();
        }
        let ledger: Box<dyn LedgerConnector> = Box::new(ChainLedgerConnector::new(connector.clone()));
        (Some(connector), ledger)
    } else {
        let ledger: Box<dyn LedgerConnector> = Box::new(
            FileLedger::with_signer(
                &settings.ledger.file_path,
                &settings.agent.id,
                Path::new(&settings.crypto.key_path),
            )
            .expect("failed to create ledger"),
        );
        (None, ledger)
    }
}

fn publish_one(settings: &AppSettings, id: &str) -> Result<()> {
    let audit = AuditLogger::new(&settings.logging.audit_path)?;
    let manager = AlertManager::new(
        &settings.storage.alerts_directory,
        Duration::from_secs(settings.dedupe.window_seconds),
    );
    let Some(alert) = manager.get_alert(id) else {
        println!("Alert {} not found", id);
        return Ok(());
    };

    let (_bc, mut ledger) = make_ledger_connector(settings, false);
    if let Some(onchain) = make_on_chain_alert(alert, &settings.agent.id) {
        match ledger.publish_alert(&onchain) {
            Ok(entry_hash) => {
                println!("Published {} with entry {}", id, entry_hash);
                audit.log(
                    "ledger_publish",
                    &serde_json::json!({
                        "report_id": id,
                        "entry_hash": entry_hash,
                        "via": "cli_publish"
                    }),
                );
            }
            Err(e) => println!("Failed to publish: {}", e),
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn publish_ledger(settings: &AppSettings) -> Result<()> {
    let manager = AlertManager::new(
        &settings.storage.alerts_directory,
        Duration::from_secs(settings.dedupe.window_seconds),
    );
    let mut ledger = FileLedger::with_signer(
        &settings.ledger.file_path,
        &settings.agent.id,
        Path::new(&settings.crypto.key_path),
    )?;
    let alerts = manager.get_all_alerts();
    for alert in &alerts {
        if let Some(onchain) = make_on_chain_alert(alert, &settings.agent.id) {
            let _ = ledger.publish_alert(&onchain)?;
        }
    }
    println!(
        "Published {} alerts to ledger file {}",
        alerts.len(),
        settings.ledger.file_path
    );
    Ok(())
}

#[allow(dead_code)]
fn sync_ledger(settings: &AppSettings) -> Result<()> {
    let mut ledger = FileLedger::new(&settings.ledger.file_path);
    let (entries, cursor) = ledger.fetch_alerts_since(0)?;
    println!(
        "Ledger entries ({}), next cursor {} (validated):",
        entries.len(),
        cursor
    );

    let validated = validate_entries_with_reports(
        &entries,
        &settings.storage.alerts_directory,
        &settings.ledger.shared_reports_path,
    );

    for e in validated {
        println!(
            "{} | hash={} | agent={} | type={:?} | ip={}",
            e.payload.report_id,
            e.payload.report_hash,
            e.payload.agent_id,
            e.payload.threat_type,
            e.payload.source_ip.unwrap_or_default()
        );
    }
    Ok(())
}

fn sync_once(
    settings: &AppSettings,
    responder_override: Option<Responder>,
    audit_override: Option<AuditLogger>,
    ledger_override: Option<Box<dyn LedgerConnector>>,
) -> Result<()> {
    let audit_arc = Arc::new(audit_override.unwrap_or_else(|| {
        AuditLogger::new(&settings.logging.audit_path).expect("audit logger")
    }));
    let responder = responder_override.unwrap_or_else(|| {
        Responder::new(
            &settings.responder.blocklist_path,
            settings.responder.apply,
            settings
                .responder
                .apply_command
                .clone()
                .filter(|s| !s.is_empty()),
            Some(audit_arc.clone()),
        )
    });

    let mut ledger: Box<dyn LedgerConnector> = if let Some(l) = ledger_override {
        l
    } else {
        let (_bc, ledger) = make_ledger_connector(settings, false);
        ledger
    };

    let cursor = load_cursor(&settings.ledger.cursor_path);
    let (entries, new_cursor) = ledger.fetch_alerts_since(cursor)?;
    if entries.is_empty() {
        println!("No new ledger entries.");
        return Ok(());
    }

    let validated = validate_entries_with_reports(
        &entries,
        &settings.storage.alerts_directory,
        &settings.ledger.shared_reports_path,
    );
    let cache_entries = merge_cache(&settings.ledger.cache_path, &validated)?;
    let previous_confirmed = load_confirmed(&settings.ledger.confirmed_path);
    let confirmed = compute_confirmed(
        &cache_entries,
        settings.ledger.consensus_k,
        settings.ledger.consensus_window_seconds,
    );
    let new_confirmed = diff_confirmed(&previous_confirmed, &confirmed);
    if let Err(err) = responder.handle_confirmed(&new_confirmed) {
        warn!("Responder failed during sync: {}", err);
    }
    if !new_confirmed.is_empty() {
        audit_arc.log("confirmed", &new_confirmed);
    }
    save_confirmed(&settings.ledger.confirmed_path, &confirmed)?;
    save_cursor(new_cursor, &settings.ledger.cursor_path)?;
    save_last_sync(&settings.ledger.last_sync_path)?;

    println!(
        "Synced {} entries (validated {}), cursor -> {}. New confirmations: {}",
        entries.len(),
        validated.len(),
        new_cursor,
        new_confirmed.len()
    );
    Ok(())
}

fn make_on_chain_alert(
    report: &threat_detector::ThreatReport,
    agent_id: &str,
) -> Option<OnChainAlert> {
    Some(OnChainAlert {
        entry_id: Uuid::new_v4().to_string(),
        report_id: report.id.clone(),
        report_hash: report.hash.clone(),
        agent_id: agent_id.to_string(),
        timestamp: report.timestamp,
        threat_type: Some(report.threat_type.clone()),
        source_ip: Some(report.source_ip.clone()),
        agent_pubkey_hash: report
            .agent_public_key
            .clone()
            .map(|pk| CryptoManager::compute_hash(pk.as_bytes())),
    })
}

fn show_confirmations(settings: &AppSettings) -> Result<()> {
    let confirmed = load_confirmed(&settings.ledger.confirmed_path);
    if confirmed.is_empty() {
        println!("No confirmed alerts.");
    } else {
        for c in confirmed {
            println!(
                "{:?} | ip={} | agents={:?} | confirmed_at={}",
                c.threat_type, c.source_ip, c.agents, c.confirmed_at
            );
        }
    }
    Ok(())
}

fn show_blocklist(settings: &AppSettings) -> Result<()> {
    let responder = Responder::new(
        &settings.responder.blocklist_path,
        settings.responder.apply,
        settings
            .responder
            .apply_command
            .clone()
            .filter(|s| !s.is_empty()),
        None,
    );
    let entries = responder.load_blocklist()?;
    if entries.is_empty() {
        println!("Blocklist is empty.");
    } else {
        for e in entries {
            println!(
                "{} | {:?} | confirmed_at={} | agents={:?}",
                e.source_ip, e.threat_type, e.confirmed_at, e.agents
            );
        }
    }
    Ok(())
}

fn show_status(settings: &AppSettings) -> Result<()> {
    let cursor = load_cursor(&settings.ledger.cursor_path);
    let last_sync = fs::read_to_string(&settings.ledger.last_sync_path)
        .unwrap_or_else(|_| "never".to_string());
    let manager = AlertManager::new(
        &settings.storage.alerts_directory,
        Duration::from_secs(settings.dedupe.window_seconds),
    );
    let alerts_count = manager.get_all_alerts().len();
    let confirmed = load_confirmed(&settings.ledger.confirmed_path);
    let chain_info = if settings.blockchain.publish_enabled {
        let (bc, _) = make_ledger_connector(settings, false);
        bc.map(|c| c.get_chain_info())
    } else {
        None
    };

    println!("Alerts stored: {}", alerts_count);
    println!("Cursor: {}", cursor);
    println!("Last sync: {}", last_sync.trim());
    println!("Confirmed alerts: {}", confirmed.len());
    if let Some(info) = chain_info {
        println!(
            "Blockchain: blocks={}, pending={}, valid={}",
            info.length, info.pending_alerts, info.is_valid
        );
    } else {
        println!("Blockchain disabled (using FileLedger)");
    }
    Ok(())
}

fn load_cursor(path: &str) -> usize {
    if let Ok(txt) = fs::read_to_string(path) {
        if let Ok(val) = txt.trim().parse::<usize>() {
            return val;
        }
    }
    0
}

fn save_cursor(cursor: usize, path: &str) -> Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, cursor.to_string())?;
    Ok(())
}

fn merge_cache(cache_path: &str, new_entries: &[LedgerEntry]) -> Result<Vec<LedgerEntry>> {
    let mut merged: Vec<LedgerEntry> = if Path::new(cache_path).exists() {
        let data = fs::read_to_string(cache_path)?;
        serde_json::from_str(&data).unwrap_or_default()
    } else {
        Vec::new()
    };
    for entry in new_entries {
        if !merged.iter().any(|e| e.entry_hash == entry.entry_hash) {
            merged.push(entry.clone());
        }
    }
    fs::write(cache_path, serde_json::to_string_pretty(&merged)?)?;
    Ok(merged)
}

fn compute_confirmed(entries: &[LedgerEntry], k: usize, window_secs: u64) -> Vec<ConfirmedAlert> {
    use std::collections::{HashMap, HashSet};
    let mut tracker: HashMap<
        (threat_detector::ThreatType, String),
        Vec<(String, chrono::DateTime<chrono::Utc>)>,
    > = HashMap::new();
    for e in entries {
        if let (Some(tt), Some(ip)) = (e.payload.threat_type.clone(), e.payload.source_ip.clone()) {
            if tt == threat_detector::ThreatType::Genesis {
                continue;
            }
            tracker
                .entry((tt, ip))
                .or_default()
                .push((e.payload.agent_id.clone(), e.payload.timestamp));
        }
    }

    let window = chrono::Duration::seconds(window_secs as i64);
    let mut confirmed = Vec::new();
    for ((tt, ip), records) in tracker {
        let mut agents: HashSet<String> = HashSet::new();
        let now = chrono::Utc::now();
        let mut timestamps = Vec::new();
        for (agent, ts) in records {
            if now.signed_duration_since(ts) <= window {
                agents.insert(agent);
                timestamps.push(ts);
            }
        }
        if agents.len() >= k {
            confirmed.push(ConfirmedAlert {
                threat_type: tt,
                source_ip: ip,
                agents: agents.into_iter().collect(),
                timestamps,
                confirmed_at: now,
            });
        }
    }
    confirmed
}

fn save_confirmed(path: &str, confirmed: &[ConfirmedAlert]) -> Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_string_pretty(confirmed)?)?;
    Ok(())
}

fn load_confirmed(path: &str) -> Vec<ConfirmedAlert> {
    if let Ok(data) = fs::read_to_string(path) {
        serde_json::from_str(&data).unwrap_or_default()
    } else {
        Vec::new()
    }
}

fn diff_confirmed(
    previous: &[ConfirmedAlert],
    current: &[ConfirmedAlert],
) -> Vec<ConfirmedAlert> {
    use std::collections::HashSet;
    let mut seen: HashSet<(threat_detector::ThreatType, String)> = HashSet::new();
    for c in previous {
        seen.insert((c.threat_type.clone(), c.source_ip.clone()));
    }

    current
        .iter()
        .filter(|c| !seen.contains(&(c.threat_type.clone(), c.source_ip.clone())))
        .cloned()
        .collect()
}

fn save_last_sync(path: &str) -> Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, chrono::Utc::now().to_rfc3339())?;
    Ok(())
}

fn save_shared_report(report: &ThreatReport, shared_path: &str) -> Result<()> {
    let path = Path::new(shared_path).join(format!("{}.json", report.id));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, serde_json::to_string_pretty(report)?)?;
    Ok(())
}

fn load_report_from_paths(report_id: &str, paths: &[&str]) -> Option<ThreatReport> {
    for base in paths {
        let path = Path::new(base).join(format!("{}.json", report_id));
        if path.exists() {
            if let Ok(data) = fs::read_to_string(&path) {
                if let Ok(report) = serde_json::from_str::<ThreatReport>(&data) {
                    return Some(report);
                }
            }
        }
    }
    None
}

fn validate_entries_with_reports(
    entries: &[LedgerEntry],
    local_dir: &str,
    shared_dir: &str,
) -> Vec<LedgerEntry> {
    let mut validated = Vec::new();
    for entry in entries {
        let rid = &entry.payload.report_id;
        let report_opt = load_report_from_paths(rid, &[local_dir, shared_dir]);
        if let Some(report) = report_opt {
            if let Ok(true) = verify_entry_with_report(entry, &report) {
                validated.push(entry.clone());
            }
        }
    }
    validated
}
