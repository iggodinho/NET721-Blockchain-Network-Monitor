// src/simulation/connection_simulator.rs
use crate::models::{NetworkEvent, Protocol};
use chrono::Utc;
use log::info;
use rand::{Rng, seq::SliceRandom};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub struct ConnectionSimulator {
    running: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    cfg: SimulationConfig,
}

impl ConnectionSimulator {
    pub fn new(cfg: SimulationConfig) -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            handle: None,
            cfg,
        }
    }

    pub fn start_simulation(&mut self, event_callback: Box<dyn Fn(NetworkEvent) + Send>) {
        self.running.store(true, Ordering::SeqCst);
        info!("Starting connection simulation...");

        let running = self.running.clone();
        let config = self.cfg.clone();

        let handle = thread::spawn(move || {
            let mut rng = rand::thread_rng();
            let mut port_scan_campaign: Option<PortScanCampaign> = None;
            let mut brute_campaign: Option<BruteForceCampaign> = None;
            let mut ddos_campaign: Option<DDoSCampaign> = None;

            // loop until stop() is called, mixing background traffic with occasional bursts
            while running.load(Ordering::SeqCst) {
                generate_background_flows(&mut rng, &event_callback, &config);

                // start or continue campaigns for more realistic attacker behavior
                if port_scan_campaign.is_none() && rng.gen_bool(config.prob_port_scan) {
                    port_scan_campaign = Some(PortScanCampaign::new(&mut rng));
                }
                if brute_campaign.is_none() && rng.gen_bool(config.prob_bruteforce) {
                    brute_campaign = Some(BruteForceCampaign::new(&mut rng));
                }
                if ddos_campaign.is_none() && rng.gen_bool(config.prob_ddos) {
                    ddos_campaign = Some(DDoSCampaign::new(&mut rng));
                }

                if let Some(c) = port_scan_campaign.as_mut() {
                    if c.tick(&mut rng, &event_callback) {
                        port_scan_campaign = None;
                    }
                }
                if let Some(c) = brute_campaign.as_mut() {
                    if c.tick(&mut rng, &event_callback) {
                        brute_campaign = None;
                    }
                }
                if let Some(c) = ddos_campaign.as_mut() {
                    if c.tick(&mut rng, &event_callback) {
                        ddos_campaign = None;
                    }
                }

                thread::sleep(Duration::from_millis(
                    rng.gen_range(config.sleep_ms_min..=config.sleep_ms_max),
                ));
            }
            info!("Connection simulation stopped");
        });
        self.handle = Some(handle);
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        info!("Stopping connection simulation");
    }

    pub fn stop_and_join(&mut self) {
        self.stop();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn generate_background_flows<R: Rng>(
    rng: &mut R,
    event_callback: &dyn Fn(NetworkEvent),
    cfg: &SimulationConfig,
) {
    let flows = rng.gen_range(cfg.background_flows_min..=cfg.background_flows_max);
    for _ in 0..flows {
        match rng.gen_range(0..8) {
            0..=3 => generate_https_session(rng, event_callback),
            4 => generate_dns_burst(rng, event_callback),
            5 => generate_smtp_session(rng, event_callback),
            6 => generate_db_query(rng, event_callback),
            _ => generate_smb_or_rdp(rng, event_callback),
        }
    }
}

fn generate_https_session<R: Rng>(rng: &mut R, event_callback: &dyn Fn(NetworkEvent)) {
    let client_ip = format!("192.168.1.{}", rng.gen_range(2..200));
    let server_ip = *WEB_SERVERS.choose(rng).unwrap_or(&"192.168.1.10");
    let request_size = rng.gen_range(200..600);
    let response_size = rng.gen_range(2_000..50_000);

    let request = NetworkEvent {
        source_ip: client_ip.clone(),
        destination_ip: server_ip.to_string(),
        source_port: rng.gen_range(49152..65535),
        destination_port: 443,
        protocol: Protocol::Tcp,
        timestamp: Utc::now(),
        payload_size: request_size,
    };
    event_callback(request);

    let response = NetworkEvent {
        source_ip: server_ip.to_string(),
        destination_ip: client_ip,
        source_port: 443,
        destination_port: rng.gen_range(49152..65535),
        protocol: Protocol::Tcp,
        timestamp: Utc::now(),
        payload_size: response_size,
    };
    event_callback(response);
}

fn generate_dns_burst<R: Rng>(rng: &mut R, event_callback: &dyn Fn(NetworkEvent)) {
    let server_ip = "192.168.1.53";
    let queries = rng.gen_range(2..5);
    for _ in 0..queries {
        let client_ip = format!("192.168.1.{}", rng.gen_range(2..200));
        let query = NetworkEvent {
            source_ip: client_ip,
            destination_ip: server_ip.to_string(),
            source_port: rng.gen_range(49152..65535),
            destination_port: 53,
            protocol: Protocol::Udp,
            timestamp: Utc::now(),
            payload_size: rng.gen_range(60..150),
        };
        event_callback(query);
    }
}

fn generate_smtp_session<R: Rng>(rng: &mut R, event_callback: &dyn Fn(NetworkEvent)) {
    let client_ip = format!("192.168.1.{}", rng.gen_range(2..50));
    let server_ip = "192.168.1.25";
    let steps = rng.gen_range(3..6);
    for i in 0..steps {
        let payload = if i == steps - 1 {
            rng.gen_range(1_000..20_000)
        } else {
            rng.gen_range(200..600)
        };
        let event = NetworkEvent {
            source_ip: client_ip.clone(),
            destination_ip: server_ip.to_string(),
            source_port: rng.gen_range(49152..65535),
            destination_port: if rng.gen_bool(0.5) { 25 } else { 587 },
            protocol: Protocol::Tcp,
            timestamp: Utc::now(),
            payload_size: payload,
        };
        event_callback(event);
    }
}

fn generate_db_query<R: Rng>(rng: &mut R, event_callback: &dyn Fn(NetworkEvent)) {
    let app_server = *WEB_SERVERS.choose(rng).unwrap_or(&"192.168.1.10");
    let db_server = *DB_SERVERS.choose(rng).unwrap_or(&"192.168.1.30");
    let payload = rng.gen_range(300..2_000);
    let port = if rng.gen_bool(0.5) { 5432 } else { 3306 };
    let event = NetworkEvent {
        source_ip: app_server.to_string(),
        destination_ip: db_server.to_string(),
        source_port: rng.gen_range(49152..65535),
        destination_port: port,
        protocol: Protocol::Tcp,
        timestamp: Utc::now(),
        payload_size: payload,
    };
    event_callback(event);
}

fn generate_smb_or_rdp<R: Rng>(rng: &mut R, event_callback: &dyn Fn(NetworkEvent)) {
    let client_ip = format!("192.168.1.{}", rng.gen_range(50..180));
    let server_ip = "192.168.1.40";
    let (port, size_range) = if rng.gen_bool(0.6) {
        (445, 800..3_000) // SMB
    } else {
        (3389, 1_000..5_000) // RDP
    };
    let event = NetworkEvent {
        source_ip: client_ip,
        destination_ip: server_ip.to_string(),
        source_port: rng.gen_range(49152..65535),
        destination_port: port,
        protocol: Protocol::Tcp,
        timestamp: Utc::now(),
        payload_size: rng.gen_range(size_range),
    };
    event_callback(event);
}

struct PortScanCampaign {
    source_ip: String,
    destinations: Vec<String>,
    ports: Vec<u16>,
    fast: bool,
}

impl PortScanCampaign {
    fn new<R: Rng>(rng: &mut R) -> Self {
        let source_ip = format!("203.0.113.{}", rng.gen_range(1..80));
        let destinations = vec![
            "192.168.1.1".to_string(),
            "192.168.1.10".to_string(),
            "192.168.1.20".to_string(),
        ];
        let mut ports: Vec<u16> = (1..1024).chain(8000..8050).collect();
        ports.shuffle(rng);
        ports.truncate(if rng.gen_bool(0.6) { 40 } else { 15 });
        let fast = rng.gen_bool(0.5);
        Self {
            source_ip,
            destinations,
            ports,
            fast,
        }
    }

    fn tick<R: Rng>(&mut self, rng: &mut R, event_callback: &dyn Fn(NetworkEvent)) -> bool {
        let batch = if self.fast {
            rng.gen_range(8..16)
        } else {
            rng.gen_range(3..7)
        };
        for _ in 0..batch {
            if let Some(port) = self.ports.pop() {
                let dest = self
                    .destinations
                    .choose(rng)
                    .cloned()
                    .unwrap_or_else(|| "192.168.1.1".to_string());
                let event = NetworkEvent {
                    source_ip: self.source_ip.clone(),
                    destination_ip: dest,
                    source_port: rng.gen_range(1024..60000),
                    destination_port: port,
                    protocol: if rng.gen_bool(0.8) {
                        Protocol::Tcp
                    } else {
                        Protocol::Udp
                    },
                    timestamp: Utc::now(),
                    payload_size: rng.gen_range(40..120),
                };
                event_callback(event);
            }
        }
        self.ports.is_empty()
    }
}

struct BruteForceCampaign {
    sources: Vec<String>,
    target: String,
    remaining: usize,
}

impl BruteForceCampaign {
    fn new<R: Rng>(rng: &mut R) -> Self {
        let pool_size = rng.gen_range(1..4);
        let mut sources = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            sources.push(format!("192.168.1.{}", rng.gen_range(100..180)));
        }
        let remaining = rng.gen_range(12..30);
        Self {
            sources,
            target: "192.168.1.1".to_string(),
            remaining,
        }
    }

    fn tick<R: Rng>(&mut self, rng: &mut R, event_callback: &dyn Fn(NetworkEvent)) -> bool {
        let burst = rng.gen_range(3..7);
        for _ in 0..burst {
            if self.remaining == 0 {
                break;
            }
            let src = self
                .sources
                .choose(rng)
                .cloned()
                .unwrap_or_else(|| "192.168.1.150".to_string());
            let event = NetworkEvent {
                source_ip: src,
                destination_ip: self.target.clone(),
                source_port: rng.gen_range(49152..65535),
                destination_port: 22,
                protocol: Protocol::Tcp,
                timestamp: Utc::now(),
                payload_size: rng.gen_range(40..120),
            };
            event_callback(event);
            self.remaining = self.remaining.saturating_sub(1);
        }
        self.remaining == 0
    }
}

struct DDoSCampaign {
    sources: Vec<String>,
    destination: String,
    port: u16,
    remaining: usize,
}

impl DDoSCampaign {
    fn new<R: Rng>(rng: &mut R) -> Self {
        let destination = if rng.gen_bool(0.5) {
            "192.168.1.1"
        } else {
            "192.168.1.10"
        };
        let port = if rng.gen_bool(0.6) { 80 } else { 443 };
        let bot_count = rng.gen_range(20..80);
        let mut sources = Vec::with_capacity(bot_count);
        for _ in 0..bot_count {
            sources.push(format!(
                "{}.{}.{}.{}",
                rng.gen_range(198..200),
                rng.gen_range(0..255),
                rng.gen_range(0..255),
                rng.gen_range(1..255)
            ));
        }
        Self {
            sources,
            destination: destination.to_string(),
            port,
            remaining: rng.gen_range(80..200),
        }
    }

    fn tick<R: Rng>(&mut self, rng: &mut R, event_callback: &dyn Fn(NetworkEvent)) -> bool {
        let burst = rng.gen_range(10..25);
        for _ in 0..burst {
            if self.remaining == 0 {
                break;
            }
            let src = self
                .sources
                .choose(rng)
                .cloned()
                .unwrap_or_else(|| "198.51.100.1".to_string());
            let event = NetworkEvent {
                source_ip: src,
                destination_ip: self.destination.clone(),
                source_port: rng.gen_range(1024..65535),
                destination_port: self.port,
                protocol: if rng.gen_bool(0.8) {
                    Protocol::Tcp
                } else {
                    Protocol::Udp
                },
                timestamp: Utc::now(),
                payload_size: rng.gen_range(300..1400),
            };
            event_callback(event);
            self.remaining = self.remaining.saturating_sub(1);
        }
        self.remaining == 0
    }
}

const WEB_SERVERS: &[&str] = &["192.168.1.10", "192.168.1.11"];
const DB_SERVERS: &[&str] = &["192.168.1.30", "192.168.1.31"];

#[derive(Clone)]
pub struct SimulationConfig {
    pub sleep_ms_min: u64,
    pub sleep_ms_max: u64,
    pub background_flows_min: u64,
    pub background_flows_max: u64,
    pub prob_port_scan: f64,
    pub prob_bruteforce: f64,
    pub prob_ddos: f64,
}
