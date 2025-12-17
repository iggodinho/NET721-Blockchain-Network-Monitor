#![no_main]
use arbitrary::Arbitrary;
use chrono::Utc;
use libfuzzer_sys::fuzz_target;
use threat_detector::{NetworkEvent, NetworkMonitor, MonitorConfig, Protocol};

#[derive(Arbitrary, Debug)]
struct EventInput {
    source_ip: String,
    destination_ip: String,
    source_port: u16,
    destination_port: u16,
    protocol: u8,
    payload_size: u16,
}

fn map_protocol(p: u8) -> Protocol {
    match p % 3 {
        0 => Protocol::Tcp,
        1 => Protocol::Udp,
        _ => Protocol::Icmp,
    }
}

fuzz_target!(|events: Vec<EventInput>| {
    let cfg = MonitorConfig::default();
    let mut monitor = NetworkMonitor::new(cfg);
    for e in events.into_iter().take(32) {
        let event = NetworkEvent {
            source_ip: e.source_ip,
            destination_ip: e.destination_ip,
            source_port: e.source_port,
            destination_port: e.destination_port,
            protocol: map_protocol(e.protocol),
            timestamp: Utc::now(),
            payload_size: e.payload_size as usize,
        };
        let _ = monitor.process_event(event);
        monitor.cleanup_old_events();
    }
});
