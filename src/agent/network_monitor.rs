// src/agent/network_monitor.rs
use crate::models::{NetworkEvent, Protocol};
use crate::settings::MonitoringSettings;
use log::warn;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, SystemTime};

pub struct NetworkMonitor {
    failed_login_attempts: HashMap<String, Vec<SystemTime>>,
    connection_attempts: HashMap<String, Vec<SystemTime>>,
    port_scan_detector: HashMap<String, HashMap<u16, SystemTime>>,
    ddos_detector: HashMap<String, Vec<SystemTime>>,
    recent_events: HashMap<String, VecDeque<NetworkEvent>>,
    cfg: MonitorConfig,
    total_events_processed: u64,
    protocol_counts: HashMap<Protocol, u64>,
    source_ip_counts: HashMap<String, u64>,
}

#[derive(Clone)]
pub struct MonitorConfig {
    pub window_size: Duration,
    pub failed_login_threshold: usize,
    pub connection_threshold: usize,
    pub port_scan_threshold: usize,
    pub ddos_threshold: usize,
    pub ddos_window: Duration,
}

impl MonitorConfig {
    pub fn from_settings(settings: &MonitoringSettings) -> Self {
        Self {
            window_size: Duration::from_secs(settings.window_size_seconds),
            failed_login_threshold: settings.failed_login_threshold,
            connection_threshold: settings.connection_threshold,
            port_scan_threshold: settings.port_scan_threshold,
            ddos_threshold: settings.ddos_threshold,
            ddos_window: Duration::from_secs(settings.ddos_window_seconds),
        }
    }
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            window_size: Duration::from_secs(300),
            failed_login_threshold: 5,
            connection_threshold: 20,
            port_scan_threshold: 10,
            ddos_threshold: 50,
            ddos_window: Duration::from_secs(60),
        }
    }
}

impl NetworkMonitor {
    pub fn new(cfg: MonitorConfig) -> Self {
        Self {
            failed_login_attempts: HashMap::new(),
            connection_attempts: HashMap::new(),
            port_scan_detector: HashMap::new(),
            ddos_detector: HashMap::new(),
            recent_events: HashMap::new(),
            cfg,
            total_events_processed: 0,
            protocol_counts: HashMap::new(),
            source_ip_counts: HashMap::new(),
        }
    }

    pub fn process_event(&mut self, event: NetworkEvent) -> Vec<DetectionResult> {
        self.total_events_processed += 1;
        *self
            .protocol_counts
            .entry(event.protocol.clone())
            .or_insert(0) += 1;
        *self
            .source_ip_counts
            .entry(event.source_ip.clone())
            .or_insert(0) += 1;

        // store recent events per source for context
        let buf = self
            .recent_events
            .entry(event.source_ip.clone())
            .or_insert_with(VecDeque::new);
        if buf.len() > 50 {
            buf.pop_front();
        }
        buf.push_back(event.clone());

        let mut threats = Vec::new();

        //failed SSH logins
        if event.destination_port == 22 {
            if self.record_failed_login(event.source_ip.clone()) {
                threats.push(DetectionResult {
                    indicator: ThreatIndicator::FailedLogin(event.source_ip.clone()),
                    evidence: self.recent_for_ip(&event.source_ip, 25),
                });
            }
        }

        //connection attempts to multiple services
        if self.record_connection_attempt(event.source_ip.clone()) {
            threats.push(DetectionResult {
                indicator: ThreatIndicator::SuspiciousConnection(event.source_ip.clone()),
                evidence: self.recent_for_ip(&event.source_ip, 25),
            });
        }

        //port scans
        if self.record_port_scan(event.source_ip.clone(), event.destination_port) {
            threats.push(DetectionResult {
                indicator: ThreatIndicator::PortScan(event.source_ip.clone()),
                evidence: self.recent_for_ip(&event.source_ip, 30),
            });
        }

        //ddos attempts (high frequency from same IP)
        if self.record_ddos_attempt(event.source_ip.clone()) {
            threats.push(DetectionResult {
                indicator: ThreatIndicator::DDoSAttempt(event.source_ip.clone()),
                evidence: self.recent_for_ip(&event.source_ip, 40),
            });
        }

        threats
    }

    fn record_failed_login(&mut self, source_ip: String) -> bool {
        let events = &mut self.failed_login_attempts;
        Self::record_event_helper(
            events,
            source_ip,
            self.cfg.failed_login_threshold,
            self.cfg.window_size,
        )
    }

    fn record_connection_attempt(&mut self, source_ip: String) -> bool {
        let events = &mut self.connection_attempts;
        Self::record_event_helper(
            events,
            source_ip,
            self.cfg.connection_threshold,
            self.cfg.window_size,
        )
    }

    fn record_port_scan(&mut self, source_ip: String, port: u16) -> bool {
        let now = SystemTime::now();
        let port_scans = self
            .port_scan_detector
            .entry(source_ip.clone())
            .or_insert_with(HashMap::new);

        //clean any old entries
        port_scans.retain(|_, timestamp| {
            now.duration_since(*timestamp)
                .unwrap_or(Duration::from_secs(0))
                < self.cfg.window_size
        });

        port_scans.insert(port, now);

        //check if there are more than threshold unique ports for the same window
        if port_scans.len() == self.cfg.port_scan_threshold {
            warn!("Port scan detected from IP: {}", source_ip);
            true
        } else {
            false
        }
    }

    fn record_ddos_attempt(&mut self, source_ip: String) -> bool {
        let events = &mut self.ddos_detector;
        Self::record_event_helper(
            events,
            source_ip,
            self.cfg.ddos_threshold,
            self.cfg.ddos_window,
        )
    }

    fn record_event_helper(
        event_map: &mut HashMap<String, Vec<SystemTime>>,
        source_ip: String,
        threshold: usize,
        window_size: Duration,
    ) -> bool {
        let now = SystemTime::now();
        let events = event_map.entry(source_ip.clone()).or_insert_with(Vec::new);

        //clean any old events
        events.retain(|timestamp| {
            now.duration_since(*timestamp)
                .unwrap_or(Duration::from_secs(0))
                < window_size
        });

        events.push(now);

        if events.len() == threshold {
            warn!(
                "Suspicious activity detected from IP: {} ({} events)",
                source_ip,
                events.len()
            );
            true
        } else {
            false
        }
    }

    pub fn cleanup_old_events(&mut self) {
        let now = SystemTime::now();

        Self::cleanup_event_map(&mut self.failed_login_attempts, now, self.cfg.window_size);
        Self::cleanup_event_map(&mut self.connection_attempts, now, self.cfg.window_size);
        Self::cleanup_event_map(&mut self.ddos_detector, now, self.cfg.ddos_window);

        self.port_scan_detector.retain(|_, ports| {
            ports.retain(|_, ts| {
                now.duration_since(*ts).unwrap_or(Duration::from_secs(0)) < self.cfg.window_size
            });
            !ports.is_empty()
        });
    }

    fn cleanup_event_map(
        event_map: &mut HashMap<String, Vec<SystemTime>>,
        now: SystemTime,
        window_size: Duration,
    ) {
        event_map.retain(|_, timestamps| {
            timestamps.retain(|ts| {
                now.duration_since(*ts).unwrap_or(Duration::from_secs(0)) < window_size
            });
            !timestamps.is_empty()
        });
    }

    //statistics for monitoring
    pub fn get_statistics(&self) -> NetworkStatistics {
        let mut top_source_ips: Vec<(String, u64)> = self
            .source_ip_counts
            .iter()
            .map(|(ip, count)| (ip.clone(), *count))
            .collect();
        top_source_ips.sort_by(|a, b| b.1.cmp(&a.1));
        top_source_ips.truncate(3);

        NetworkStatistics {
            total_events_processed: self.total_events_processed,
            failed_login_count: self.failed_login_attempts.values().map(|v| v.len()).sum(),
            connection_attempt_count: self.connection_attempts.values().map(|v| v.len()).sum(),
            port_scan_count: self.port_scan_detector.len(),
            ddos_attempt_count: self.ddos_detector.len(),
            monitored_ips: self.failed_login_attempts.len()
                + self.connection_attempts.len()
                + self.port_scan_detector.len()
                + self.ddos_detector.len(),
            protocol_counts: self.protocol_counts.clone(),
            top_source_ips,
        }
    }

    fn recent_for_ip(&self, ip: &str, max: usize) -> Vec<NetworkEvent> {
        self.recent_events
            .get(ip)
            .map(|deque| deque.iter().rev().take(max).cloned().collect::<Vec<_>>())
            .unwrap_or_default()
    }
}

#[derive(Debug)]
pub struct NetworkStatistics {
    pub total_events_processed: u64,
    pub failed_login_count: usize,
    pub connection_attempt_count: usize,
    pub port_scan_count: usize,
    pub ddos_attempt_count: usize,
    pub monitored_ips: usize,
    pub protocol_counts: HashMap<Protocol, u64>,
    pub top_source_ips: Vec<(String, u64)>,
}

#[derive(Debug, Clone)]
pub enum ThreatIndicator {
    FailedLogin(String),
    PortScan(String),
    SuspiciousConnection(String),
    DDoSAttempt(String),
}

#[derive(Debug, Clone)]
pub struct DetectionResult {
    pub indicator: ThreatIndicator,
    pub evidence: Vec<NetworkEvent>,
}

impl ThreatIndicator {
    pub fn get_ip(&self) -> &str {
        match self {
            ThreatIndicator::FailedLogin(ip) => ip,
            ThreatIndicator::PortScan(ip) => ip,
            ThreatIndicator::SuspiciousConnection(ip) => ip,
            ThreatIndicator::DDoSAttempt(ip) => ip,
        }
    }

    pub fn get_description(&self) -> String {
        match self {
            ThreatIndicator::FailedLogin(ip) => format!("Multiple failed logins from {}", ip),
            ThreatIndicator::PortScan(ip) => format!("Port scan detected from {}", ip),
            ThreatIndicator::SuspiciousConnection(ip) => {
                format!("Suspicious connection pattern from {}", ip)
            }
            ThreatIndicator::DDoSAttempt(ip) => format!("Potential DDoS attempt from {}", ip),
        }
    }
}
