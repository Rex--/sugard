//! Configurable threshold-based alert engine sink (low, urgent low, high, very high).

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::app::sinks::{DomainEvent, Sink};
use crate::domain::glucose::{HIGH_THRESHOLD_MGDL, LOW_THRESHOLD_MGDL, VHIGH_THRESHOLD_MGDL};
use crate::domain::time::parse_utc;
use crate::protocol::G7GlucoseReading;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    UrgentLow,
    Low,
    High,
    VeryHigh,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlertEvent {
    pub kind: AlertKind,
    pub glucose_mgdl: u16,
    pub trend_arrow: String,
    pub timestamp_utc: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct AlertConfig {
    pub urgent_low_mgdl: u16,
    pub low_mgdl: u16,
    pub high_mgdl: u16,
    pub very_high_mgdl: u16,
    pub cooldown_seconds: i64,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            urgent_low_mgdl: 55,
            low_mgdl: LOW_THRESHOLD_MGDL,
            high_mgdl: HIGH_THRESHOLD_MGDL,
            very_high_mgdl: VHIGH_THRESHOLD_MGDL,
            cooldown_seconds: 15 * 60,
        }
    }
}

/// Pure alert classifier returning the triggered `AlertEvent` for a reading, if any.
pub fn evaluate_reading(cfg: &AlertConfig, r: &G7GlucoseReading) -> Option<AlertEvent> {
    let mgdl = r.glucose_mgdl?;
    let (kind, label) = if mgdl < cfg.urgent_low_mgdl {
        (AlertKind::UrgentLow, "URGENT LOW")
    } else if mgdl < cfg.low_mgdl {
        (AlertKind::Low, "LOW")
    } else if mgdl > cfg.very_high_mgdl {
        (AlertKind::VeryHigh, "VERY HIGH")
    } else if mgdl > cfg.high_mgdl {
        (AlertKind::High, "HIGH")
    } else {
        return None;
    };
    Some(AlertEvent {
        kind,
        glucose_mgdl: mgdl,
        trend_arrow: r.trend_arrow.clone(),
        timestamp_utc: r.effective_utc().to_string(),
        message: format!("{label} glucose: {mgdl} mg/dL {}", r.trend_arrow),
    })
}

/// Stateful sink that evaluates incoming readings with per-kind cooldown suppression.
pub struct AlertEngineSink {
    cfg: AlertConfig,
    last_fired: HashMap<AlertKind, DateTime<Utc>>,
    pub fired: Vec<AlertEvent>,
}

impl AlertEngineSink {
    pub fn new(cfg: AlertConfig) -> Self {
        Self {
            cfg,
            last_fired: HashMap::new(),
            fired: Vec::new(),
        }
    }

    pub fn process_reading(&mut self, r: &G7GlucoseReading, now: DateTime<Utc>) -> Option<AlertEvent> {
        let ev = evaluate_reading(&self.cfg, r)?;
        if let Some(prev) = self.last_fired.get(&ev.kind) {
            if (now - *prev).num_seconds() < self.cfg.cooldown_seconds {
                return None;
            }
        }
        self.last_fired.insert(ev.kind.clone(), now);
        self.fired.push(ev.clone());
        warn!("{}", ev.message);
        Some(ev)
    }
}

impl Sink for AlertEngineSink {
    async fn handle(&mut self, event: &DomainEvent) -> anyhow::Result<()> {
        if let DomainEvent::NewReadings { items, .. } = event {
            for r in items {
                let ts = parse_utc(r.effective_utc()).unwrap_or_else(Utc::now);
                let _ = self.process_reading(r, ts);
            }
        }
        Ok(())
    }
}
