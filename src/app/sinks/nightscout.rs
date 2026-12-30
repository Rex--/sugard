//! Pure Nightscout REST payload adapter and persistent cursor sink (zero HTTP/C deps).

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::app::sinks::{DomainEvent, Sink};
use crate::domain::pump::BolusEvent;
use crate::domain::time::parse_utc;
use crate::protocol::G7GlucoseReading;

/// Nightscout `/api/v1/entries` SGV entry JSON schema.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NightscoutEntry {
    #[serde(rename = "type")]
    pub entry_type: String,
    pub sgv: u16,
    pub date: i64,
    #[serde(rename = "dateString")]
    pub date_string: String,
    pub direction: String,
    pub device: String,
}

/// Nightscout `/api/v1/treatments` bolus JSON schema.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NightscoutTreatment {
    #[serde(rename = "eventType")]
    pub event_type: String,
    pub insulin: f64,
    #[serde(rename = "created_at")]
    pub created_at: String,
    #[serde(rename = "enteredBy")]
    pub entered_by: String,
    pub notes: Option<String>,
}

/// Map `sugard` trend arrows to canonical Nightscout direction strings.
pub fn trend_to_nightscout_direction(arrow: &str) -> &'static str {
    match arrow {
        "↑↑" => "DoubleUp",
        "↑" => "SingleUp",
        "↗" => "FortyFiveUp",
        "→" => "Flat",
        "↘" => "FortyFiveDown",
        "↓" => "SingleDown",
        "↓↓" => "DoubleDown",
        _ => "NONE",
    }
}

pub fn reading_to_entry(r: &G7GlucoseReading) -> Option<NightscoutEntry> {
    let sgv = r.glucose_mgdl?;
    let dt = parse_utc(r.effective_utc())?;
    Some(NightscoutEntry {
        entry_type: "sgv".into(),
        sgv,
        date: dt.timestamp_millis(),
        date_string: r.effective_utc().to_string(),
        direction: trend_to_nightscout_direction(&r.trend_arrow).into(),
        device: format!("sugard/{}", r.source),
    })
}

pub fn bolus_to_treatment(b: &BolusEvent) -> NightscoutTreatment {
    NightscoutTreatment {
        event_type: if b.is_auto_bolus {
            "Correction Bolus".into()
        } else {
            "Meal Bolus".into()
        },
        insulin: b.units,
        created_at: b.timestamp_utc.clone(),
        entered_by: "sugard".into(),
        notes: b.source.clone(),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NightscoutCursor {
    pub last_entry_utc: Option<String>,
    pub last_treatment_utc: Option<String>,
}

/// Sink that formats incoming readings/boluses into Nightscout payloads and tracks upload cursors.
///
/// Transport-agnostic: callers drain `pending_entries` / `pending_treatments` and call
/// `mark_flushed()` using whichever HTTP client or external uploader they prefer.
pub struct NightscoutSink {
    cursor_path: Option<PathBuf>,
    pub cursor: NightscoutCursor,
    pub pending_entries: Vec<NightscoutEntry>,
    pub pending_treatments: Vec<NightscoutTreatment>,
}

impl NightscoutSink {
    pub fn new(cursor_path: Option<PathBuf>) -> Self {
        let cursor = cursor_path
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            cursor_path,
            cursor,
            pending_entries: Vec::new(),
            pending_treatments: Vec::new(),
        }
    }

    pub fn mark_flushed(&mut self) -> std::io::Result<()> {
        if let Some(last) = self.pending_entries.last() {
            self.cursor.last_entry_utc = Some(last.date_string.clone());
        }
        if let Some(last) = self.pending_treatments.last() {
            self.cursor.last_treatment_utc = Some(last.created_at.clone());
        }
        self.pending_entries.clear();
        self.pending_treatments.clear();
        if let Some(ref path) = self.cursor_path {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let payload = serde_json::to_string_pretty(&self.cursor)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            fs::write(path, payload)?;
        }
        Ok(())
    }
}

impl Sink for NightscoutSink {
    async fn handle(&mut self, event: &DomainEvent) -> anyhow::Result<()> {
        match event {
            DomainEvent::NewReadings { items, .. } => {
                for r in items {
                    if let Some(entry) = reading_to_entry(r) {
                        let is_newer = self
                            .cursor
                            .last_entry_utc
                            .as_deref()
                            .is_none_or(|c| entry.date_string.as_str() > c);
                        if is_newer {
                            self.pending_entries.push(entry);
                        }
                    }
                }
            }
            DomainEvent::NewBoluses { items, .. } => {
                for b in items {
                    let is_newer = self
                        .cursor
                        .last_treatment_utc
                        .as_deref()
                        .is_none_or(|c| b.timestamp_utc.as_str() > c);
                    if is_newer {
                        self.pending_treatments.push(bolus_to_treatment(b));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}
