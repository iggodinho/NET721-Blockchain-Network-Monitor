use chrono::Utc;
use std::path::Path;
use threat_detector::Protocol;
use threat_detector::{NetworkEvent, ThreatDetector, ThreatLevel, ThreatType};

#[test]
fn verify_report_roundtrip() {
    let key_path = std::env::temp_dir().join("agent-test.key");
    let detector =
        ThreatDetector::new("agent-test".to_string(), Path::new(&key_path)).expect("detector init");

    let event = NetworkEvent {
        source_ip: "192.168.1.10".to_string(),
        destination_ip: "192.168.1.1".to_string(),
        source_port: 50000,
        destination_port: 22,
        protocol: Protocol::Tcp,
        timestamp: Utc::now(),
        payload_size: 128,
    };

    let report = detector
        .create_threat_report(
            ThreatType::FailedLogin,
            ThreatLevel::High,
            "Test failed logins".to_string(),
            event.source_ip.clone(),
            vec![event],
        )
        .expect("report creation");

    assert!(report.verify().expect("verification should succeed"));

    let mut tampered = report.clone();
    tampered.description = "Tampered".to_string();
    assert!(
        !tampered
            .verify()
            .expect("tampered verification should fail")
    );
}
