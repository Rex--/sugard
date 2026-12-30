//! Pump telemetry state and canonical typed patch application.

use serde::{Deserialize, Serialize};

/// Persistent + volatile Tandem pump state (`state.json` compatible schema).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PumpState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_num: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pump_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charging: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iob_units: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iob_time_remaining_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iob_updated_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_insulin_units: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_basal_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_basal_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_bolus_units: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_bolus_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_iq_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ap_control_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgm_session_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgm_sensor_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgm_session_duration_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgm_session_remaining_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgm_grace_period: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgm_status_updated_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor_started_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_history_seq: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_history_seq: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_history_utc: Option<String>,
    /// Un-fetched inclusive `[lo, hi]` sequence ranges left behind when a forward
    /// `HistoryLog` sync stopped early (e.g., mid-stream BLE disconnect).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_history_gaps: Vec<(u32, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_utc: Option<String>,
}

/// Architecture-level alias for `PumpState`.
pub type PumpTelemetry = PumpState;

/// Partial update to `PumpState` produced by Tandem sessions/drivers.
///
/// Centralizing `apply()` removes the duplicated 60-line merge closures that
/// previously lived in `fetch_full_snapshot` and `handle_qualifying_event`.
#[derive(Debug, Clone, Default)]
pub struct PumpTelemetryPatch {
    pub address: Option<String>,
    pub name: Option<String>,
    pub api_version: Option<String>,
    pub serial_num: Option<u32>,
    pub pump_rev: Option<String>,
    pub battery_pct: Option<u8>,
    pub charging: Option<bool>,
    pub iob_units: Option<f64>,
    pub iob_time_remaining_s: Option<u32>,
    pub iob_updated_utc: Option<String>,
    pub remaining_insulin_units: Option<u16>,
    pub current_basal_rate: Option<f64>,
    pub profile_basal_rate: Option<f64>,
    pub last_bolus_units: Option<f64>,
    pub last_bolus_utc: Option<String>,
    pub control_iq_mode: Option<String>,
    pub ap_control_state: Option<String>,
    pub cgm_session_state: Option<String>,
    pub cgm_sensor_type: Option<String>,
    pub cgm_session_duration_s: Option<u32>,
    pub cgm_session_remaining_s: Option<u32>,
    pub cgm_grace_period: Option<bool>,
    pub cgm_status_updated_utc: Option<String>,
    pub sensor_started_utc: Option<String>,
    pub updated_utc: Option<String>,
}

impl PumpTelemetryPatch {
    pub fn is_empty(&self) -> bool {
        self.address.is_none()
            && self.name.is_none()
            && self.api_version.is_none()
            && self.serial_num.is_none()
            && self.pump_rev.is_none()
            && self.battery_pct.is_none()
            && self.charging.is_none()
            && self.iob_units.is_none()
            && self.iob_time_remaining_s.is_none()
            && self.remaining_insulin_units.is_none()
            && self.current_basal_rate.is_none()
            && self.profile_basal_rate.is_none()
            && self.last_bolus_units.is_none()
            && self.control_iq_mode.is_none()
            && self.ap_control_state.is_none()
            && self.cgm_session_state.is_none()
            && self.cgm_sensor_type.is_none()
            && self.cgm_session_duration_s.is_none()
            && self.cgm_session_remaining_s.is_none()
            && self.cgm_grace_period.is_none()
            && self.sensor_started_utc.is_none()
    }

    pub fn apply(&self, p: &mut PumpState) {
        if let Some(ref v) = self.address {
            p.address = Some(v.clone());
        }
        if let Some(ref v) = self.name {
            p.name = Some(v.clone());
        }
        if let Some(ref v) = self.api_version {
            p.api_version = Some(v.clone());
        }
        if let Some(v) = self.serial_num {
            p.serial_num = Some(v);
        }
        if let Some(ref v) = self.pump_rev {
            p.pump_rev = Some(v.clone());
        }
        if let Some(v) = self.battery_pct {
            p.battery_pct = Some(v);
        }
        if let Some(v) = self.charging {
            p.charging = Some(v);
        }
        if let Some(v) = self.iob_units {
            p.iob_units = Some(v);
        }
        if let Some(v) = self.iob_time_remaining_s {
            p.iob_time_remaining_s = Some(v);
        }
        if let Some(ref v) = self.iob_updated_utc {
            p.iob_updated_utc = Some(v.clone());
        }
        if let Some(v) = self.remaining_insulin_units {
            p.remaining_insulin_units = Some(v);
        }
        if let Some(v) = self.current_basal_rate {
            p.current_basal_rate = Some(v);
        }
        if let Some(v) = self.profile_basal_rate {
            p.profile_basal_rate = Some(v);
        }
        if let Some(v) = self.last_bolus_units {
            p.last_bolus_units = Some(v);
        }
        if let Some(ref v) = self.last_bolus_utc {
            p.last_bolus_utc = Some(v.clone());
        }
        if let Some(ref v) = self.control_iq_mode {
            p.control_iq_mode = Some(v.clone());
        }
        if let Some(ref v) = self.ap_control_state {
            p.ap_control_state = Some(v.clone());
        }
        if let Some(ref v) = self.cgm_session_state {
            p.cgm_session_state = Some(v.clone());
        }
        if let Some(ref v) = self.cgm_sensor_type {
            p.cgm_sensor_type = Some(v.clone());
        }
        if let Some(v) = self.cgm_session_duration_s {
            p.cgm_session_duration_s = Some(v);
        }
        if let Some(v) = self.cgm_session_remaining_s {
            p.cgm_session_remaining_s = Some(v);
        }
        if let Some(v) = self.cgm_grace_period {
            p.cgm_grace_period = Some(v);
        }
        if let Some(ref v) = self.cgm_status_updated_utc {
            p.cgm_status_updated_utc = Some(v.clone());
        }
        if let Some(ref v) = self.sensor_started_utc {
            p.sensor_started_utc = Some(v.clone());
        }
        if let Some(ref v) = self.updated_utc {
            p.updated_utc = Some(v.clone());
        }
    }
}

/// Completed insulin bolus record logged to `boluses.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BolusEvent {
    pub timestamp_utc: String,
    #[serde(default)]
    pub bolus_id: u16,
    pub units: f64,
    #[serde(default)]
    pub is_auto_bolus: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}
