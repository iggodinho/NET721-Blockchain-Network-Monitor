use anyhow::Result;
use serde::Deserialize;

#[derive(Debug, Deserialize, Clone)]
pub struct AgentSettings {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct MonitoringSettings {
    pub window_size_seconds: u64,
    pub failed_login_threshold: usize,
    pub connection_threshold: usize,
    pub port_scan_threshold: usize,
    pub ddos_threshold: usize,
    pub ddos_window_seconds: u64,
}

#[derive(Debug, Deserialize, Clone)]
pub struct StorageSettings {
    pub alerts_directory: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct CryptoSettings {
    pub key_path: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct DedupeSettings {
    pub window_seconds: u64,
}

#[derive(Debug, Deserialize, Clone)]
pub struct LedgerSettings {
    pub file_path: String,
    pub cursor_path: String,
    pub shared_reports_path: String,
    pub sync_interval_seconds: u64,
    pub confirmed_path: String,
    pub cache_path: String,
    pub consensus_k: usize,
    pub consensus_window_seconds: u64,
    #[serde(default = "default_last_sync_path")]
    pub last_sync_path: String,
}

fn default_last_sync_path() -> String {
    "./ledger_last_sync.txt".to_string()
}

#[derive(Debug, Deserialize, Clone)]
pub struct SimulationSettings {
    pub sleep_ms_min: u64,
    pub sleep_ms_max: u64,
    pub background_flows_min: u64,
    pub background_flows_max: u64,
    pub prob_port_scan: f64,
    pub prob_bruteforce: f64,
    pub prob_ddos: f64,
}

#[derive(Debug, Deserialize, Clone)]
pub struct RunSettings {
    pub duration_seconds: u64,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ResponderSettings {
    pub blocklist_path: String,
    #[serde(default)]
    pub apply: bool,
    #[serde(default)]
    pub apply_command: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct LoggingSettings {
    pub audit_path: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct BlockchainSettings {
    pub chain_path: String,
    pub difficulty: usize,
    pub publish_enabled: bool,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AppSettings {
    pub agent: AgentSettings,
    pub monitoring: MonitoringSettings,
    pub storage: StorageSettings,
    pub crypto: CryptoSettings,
    pub dedupe: DedupeSettings,
    pub ledger: LedgerSettings,
    pub simulation: SimulationSettings,
    pub run: RunSettings,
    pub blockchain: BlockchainSettings, 
    pub responder: ResponderSettings,
    pub logging: LoggingSettings,
}

impl AppSettings {
    pub fn load() -> Result<Self> {
        let settings = config::Config::builder()
            .add_source(config::File::with_name("config/default"))
            .add_source(config::Environment::with_prefix("THREAT").separator("__"))
            .build()?;

        Ok(settings.try_deserialize()?)
    }
}
