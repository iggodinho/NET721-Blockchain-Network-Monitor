use crate::models::ThreatType;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmedAlert {
    pub threat_type: ThreatType,
    pub source_ip: String,
    pub agents: Vec<String>,
    pub timestamps: Vec<DateTime<Utc>>,
    pub confirmed_at: DateTime<Utc>,
}
