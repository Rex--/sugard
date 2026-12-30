//! Core glucose reading and sensor telemetry record types (schema-compatible with JSONL/state.json).

use chrono::Local;
use serde::{Deserialize, Serialize};

use crate::time::{format_duration, local_tz_abbrev, parse_utc};

pub fn state_name_for_code(code: u8) -> &'static str {
    match code {
        0x00 => "Unknown",
        0x01 => "Stopped",
        0x02 => "Warmup",
        0x03 => "Unused",
        0x04 => "First of Two Calibrations Needed",
        0x05 => "Second Calibration Needed",
        0x06 => "OK",
        0x07 => "Needs Calibration",
        0x08 => "Calibration Error 1",
        0x09 => "Calibration Error 0",
        0x0A => "Calibration Linearity Fit Failure",
        0x0B => "Sensor Failed Due to Counts Aberration",
        0x0C => "Sensor Failed Due to Residual Aberration",
        0x0D => "Out of Calibration Due to Outlier",
        0x0E => "Outlier Calibration Request",
        0x0F => "Session Expired",
        0x10 => "Session Failed Due to Unrecoverable Error",
        0x11 => "Session Failed Due to Transmitter Error",
        0x12 => "Temporary Sensor Issue (Wait)",
        0x13 => "Sensor Failed Due to Progressive Sensor Decay",
        0x14 => "Sensor Failed Due to High Counts Aberration",
        0x15 => "Sensor Failed Due to Low Counts Aberration",
        0x16 => "Sensor Restarted",
        0x18 => "OK (18)",
        _ => "Unknown",
    }
}

pub fn fmt_volts(val: u16) -> String {
    if val >= 1000 {
        format!("{:.2}V", val as f64 / 1000.0)
    } else if val >= 100 {
        format!("{:.2}V", val as f64 / 100.0)
    } else {
        format!("{val}mV")
    }
}

fn default_source() -> String {
    "live".to_string()
}

fn default_arrow() -> String {
    "?".to_string()
}

fn default_state_name() -> String {
    "Unknown".to_string()
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct G7GlucoseReading {
    #[serde(default)]
    pub received_utc: String,
    #[serde(default)]
    pub opcode: u8,
    #[serde(default)]
    pub status: u8,
    #[serde(default)]
    pub timestamp_s: u32,
    #[serde(default)]
    pub sequence: Option<u32>,
    #[serde(default)]
    pub age_s: u32,
    #[serde(default)]
    pub glucose_mgdl: Option<u16>,
    #[serde(default)]
    pub glucose_mmol: Option<f64>,
    #[serde(default)]
    pub display_only: bool,
    #[serde(default)]
    pub state_code: u8,
    #[serde(default = "default_state_name")]
    pub state_name: String,
    #[serde(default)]
    pub trend_mgdl_min: Option<f64>,
    #[serde(default = "default_arrow")]
    pub trend_arrow: String,
    #[serde(default)]
    pub predicted_mgdl: Option<u16>,
    #[serde(default)]
    pub info: u8,
    #[serde(default)]
    pub raw_hex: String,
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_backfill: bool,
    #[serde(default)]
    pub reading_ts_s: Option<u32>,
    #[serde(default)]
    pub reading_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor_address: Option<String>,
}

impl G7GlucoseReading {
    pub fn effective_reading_ts(&self) -> Option<u32> {
        if let Some(rts) = self.reading_ts_s {
            return Some(rts);
        }
        Some(self.timestamp_s.saturating_sub(self.age_s))
    }

    pub fn effective_utc(&self) -> &str {
        self.reading_utc
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.received_utc)
    }

    pub fn format_line(&self, use_mmol: bool) -> String {
        let (bg, tr, pred) = if use_mmol {
            let bg = match self.glucose_mmol {
                Some(m) => format!("{m:.1} mmol/L"),
                None => match self.glucose_mgdl {
                    Some(g) => format!("{:.1} mmol/L", g as f64 / 18.0182),
                    None => "N/A".into(),
                },
            };
            let tr = match self.trend_mgdl_min {
                Some(r) => format!("{:+.2} mmol/L/min {}", r / 18.0182, self.trend_arrow),
                None => "trend N/A".into(),
            };
            let pred = match self.predicted_mgdl {
                Some(p) => format!("pred={:.1}", p as f64 / 18.0182),
                None => "pred=N/A".into(),
            };
            (bg, tr, pred)
        } else {
            let bg = match self.glucose_mgdl {
                Some(g) => format!("{g} mg/dL"),
                None => "N/A".into(),
            };
            let tr = match self.trend_mgdl_min {
                Some(r) => format!("{r:+.1} mg/dL/min {}", self.trend_arrow),
                None => "trend N/A".into(),
            };
            let pred = match self.predicted_mgdl {
                Some(p) => format!("pred={p}"),
                None => "pred=N/A".into(),
            };
            (bg, tr, pred)
        };
        let disp = if self.display_only {
            " [display-only]"
        } else {
            ""
        };
        let tag = if self.is_backfill || self.source == "backfill" {
            "[BF]"
        } else {
            ""
        };
        let seq_str = self
            .sequence
            .map(|s| s.to_string())
            .unwrap_or_else(|| "?".into());
        let raw_ts = self.effective_utc();
        let ts_label = match parse_utc(raw_ts) {
            Some(dt) => {
                let tz = local_tz_abbrev(dt);
                format!("{} {tz}", dt.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S"))
            }
            None => raw_ts.to_string(),
        };
        format!(
            "[{ts_label}]{tag} Glucose: {bg}{disp} | {tr} | State: {} (0x{:02x}) | {pred} | seq={seq_str} age={}s uptime={}s",
            self.state_name, self.state_code, self.age_s, self.timestamp_s
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct G7BatteryStatus {
    pub status: u8,
    pub voltage_a: u16,
    pub voltage_b: u16,
    pub runtime_days: i32,
    pub temperature_c: i8,
    pub resistance: Option<u16>,
    pub raw_hex: String,
    pub updated_utc: String,
}

impl G7BatteryStatus {
    pub fn format_line(&self) -> String {
        let res = match self.resistance {
            Some(r) => format!(" resist={r}"),
            None => String::new(),
        };
        let rt = if self.runtime_days >= 0 {
            format!("{}d", self.runtime_days)
        } else {
            "N/A".into()
        };
        format!(
            "Battery: V_static={} V_load={} temp={}°C runtime={rt}{res} (status=0x{:02x})",
            fmt_volts(self.voltage_a),
            fmt_volts(self.voltage_b),
            self.temperature_c,
            self.status
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct G7VersionInfo {
    pub status: u8,
    pub firmware_version: String,
    pub sw_number: u32,
    pub silicon_version: u32,
    pub serial_number: String,
    pub raw_hex: String,
    pub updated_utc: String,
}

impl G7VersionInfo {
    pub fn format_line(&self) -> String {
        format!(
            "Version: fw={} sw={} silicon=0x{:08x} serial={}",
            self.firmware_version, self.sw_number, self.silicon_version, self.serial_number
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct G7ExtendedVersionInfo {
    pub status: u8,
    pub session_length_s: u32,
    pub warmup_length_s: u16,
    pub algorithm_version: u32,
    pub hardware_version: u8,
    pub max_lifetime_days: u16,
    pub raw_hex: String,
    pub updated_utc: String,
}

impl G7ExtendedVersionInfo {
    pub fn format_line(&self) -> String {
        format!(
            "Extended: session={} warmup={} algo=0x{:08x} hw=0x{:02x} max_life={}d",
            format_duration(self.session_length_s as i64),
            format_duration(self.warmup_length_s as i64),
            self.algorithm_version,
            self.hardware_version,
            self.max_lifetime_days
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct G7CalibrationBounds {
    pub status: u8,
    pub session_number: u8,
    pub session_signature: u32,
    pub last_bg_mgdl: u16,
    pub last_calibration_time_s: u32,
    pub processing_status_code: u8,
    pub processing_status: String,
    pub calibrations_permitted: bool,
    pub last_bg_display_code: u8,
    pub last_bg_display: String,
    pub last_processing_update_time_s: u32,
    pub raw_hex: String,
    pub updated_utc: String,
}

impl G7CalibrationBounds {
    pub fn format_line(&self) -> String {
        let last_bg = if self.last_bg_mgdl > 0 {
            format!(
                "{} mg/dL @ {}",
                self.last_bg_mgdl,
                format_duration(self.last_calibration_time_s as i64)
            )
        } else {
            "none".into()
        };
        let perm = if self.calibrations_permitted {
            "yes"
        } else {
            "no"
        };
        format!(
            "Calibration: {} | permitted={perm} | last_bg={last_bg} | session=#{}",
            self.processing_status, self.session_number
        )
    }
}
