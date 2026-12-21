//! Dexcom G7 telemetry, backfill, and glucose packet decoders.
//!
//! All `serde` structs match the exact JSONL and `g7_state.json` schema of Python `g7_reader`.

use chrono::{DateTime, Duration, Local, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const GLUCOSE_OPCODE: u8 = 0x4E;
pub const BATTERY_OPCODE: u8 = 0x22;
pub const CAL_BOUNDS_OPCODE: u8 = 0x32;
pub const VERSION_OPCODE: u8 = 0x4A;
pub const VERSION_EXT_OPCODE: u8 = 0x52;
pub const BACKFILL_OPCODE: u8 = 0x59;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("packet too short for {kind}: expected >= {expected} bytes, got {got} ({hex})")]
    PacketTooShort {
        kind: &'static str,
        expected: usize,
        got: usize,
        hex: String,
    },
    #[error("unexpected opcode: expected 0x{expected:02X}, got 0x{got:02X}")]
    UnexpectedOpcode { expected: u8, got: u8 },
}

pub const G7_WARMUP_SECONDS: i64 = 27 * 60; // G7 firmware 0x52 warmup_length_s = 1620s (27 min)

pub fn is_warmup_state(state_code: u8) -> bool {
    state_code == 0x02
}

pub fn is_stopped_state(state_code: u8) -> bool {
    state_code == 0x01
}

pub fn is_expired_state(state_code: u8) -> bool {
    state_code == 0x0F
}

pub fn is_failed_state(state_code: u8) -> bool {
    matches!(state_code, 0x0B | 0x0C | 0x10 | 0x11 | 0x13 | 0x14 | 0x15)
}

pub fn is_temp_issue_state(state_code: u8) -> bool {
    state_code == 0x12
}

pub fn is_terminal_sensor_state(state_code: u8) -> bool {
    is_expired_state(state_code) || is_stopped_state(state_code) || is_failed_state(state_code)
}

/// Estimate remaining warmup seconds for a `Warmup` (`0x02`) reading.
///
/// Uses the sensor's `0x52` `warmup_length_s` when provided, otherwise defaults to `G7_WARMUP_SECONDS` (27m).
pub fn warmup_remaining_seconds(
    rec: &G7GlucoseReading,
    now: DateTime<Utc>,
    warmup_length_s: Option<u32>,
) -> Option<i64> {
    if !is_warmup_state(rec.state_code) {
        return None;
    }
    let total_warmup_s = warmup_length_s
        .filter(|&v| v > 0)
        .map(|v| v as i64)
        .unwrap_or(G7_WARMUP_SECONDS);
    let elapsed_since_pkt = parse_utc(rec.effective_utc())
        .map(|dt| (now - dt).num_seconds().max(0))
        .unwrap_or(0);
    let est_uptime_s = rec.timestamp_s as i64 + elapsed_since_pkt;
    Some((total_warmup_s - est_uptime_s).max(0))
}

pub fn calibration_state_name(code: u8) -> String {
    match code {
        0x00 => "Unknown".into(),
        0x01 => "Stopped".into(),
        0x02 => "Warmup".into(),
        0x03 => "Unused".into(),
        0x04 => "First of Two Calibrations Needed".into(),
        0x05 => "Second Calibration Needed".into(),
        0x06 => "OK".into(),
        0x07 => "Needs Calibration".into(),
        0x08 => "Calibration Error 1".into(),
        0x09 => "Calibration Error 0".into(),
        0x0A => "Calibration Linearity Fit Failure".into(),
        0x0B => "Sensor Failed Due to Counts Aberration".into(),
        0x0C => "Sensor Failed Due to Residual Aberration".into(),
        0x0D => "Out of Calibration Due to Outlier".into(),
        0x0E => "Outlier Calibration Request".into(),
        0x0F => "Session Expired".into(),
        0x10 => "Session Failed Due to Unrecoverable Error".into(),
        0x11 => "Session Failed Due to Transmitter Error".into(),
        0x12 => "Temporary Sensor Issue (Wait)".into(),
        0x13 => "Sensor Failed Due to Progressive Sensor Decay".into(),
        0x14 => "Sensor Failed Due to High Counts Aberration".into(),
        0x15 => "Sensor Failed Due to Low Counts Aberration".into(),
        0x16 => "Sensor Restarted".into(),
        0x18 => "OK (18)".into(),
        other => format!("State_0x{other:02X}"),
    }
}

pub fn cal_processing_status_name(code: u8) -> String {
    match code {
        0 => "None".into(),
        1 => "Factory Calibrated".into(),
        2 => "In Progress".into(),
        3 => "Complete (High)".into(),
        4 => "Complete (Low)".into(),
        other => format!("Status_{other}"),
    }
}

pub fn backfill_result_name(code: u8) -> String {
    match code {
        0 => "Success".into(),
        1 => "No Records".into(),
        2 => "Oversized".into(),
        other => format!("Result_{other}"),
    }
}

pub fn display_type_name(code: u8) -> String {
    match code {
        0 => "None".into(),
        1 => "Receiver".into(),
        2 => "Phone".into(),
        3 => "Pump".into(),
        4 => "Watch".into(),
        other => format!("Display_{other}"),
    }
}

pub fn trend_arrow(rate: Option<f64>) -> &'static str {
    let Some(r) = rate else {
        return "?";
    };
    if r >= 3.0 {
        "↑↑"
    } else if r >= 2.0 {
        "↑"
    } else if r >= 1.0 {
        "↗"
    } else if r > -1.0 {
        "→"
    } else if r > -2.0 {
        "↘"
    } else if r > -3.0 {
        "↓"
    } else {
        "↓↓"
    }
}

pub fn format_duration(seconds: i64) -> String {
    if seconds < 0 {
        return format!("-{}", format_duration(-seconds));
    }
    let days = seconds / 86_400;
    let rem = seconds % 86_400;
    let hours = rem / 3_600;
    let rem = rem % 3_600;
    let mins = rem / 60;
    let secs = rem % 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m {secs}s")
    } else {
        format!("{secs}s")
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

pub fn local_tz_abbrev(dt: DateTime<Utc>) -> String {
    unsafe {
        let secs = dt.timestamp() as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if !libc::localtime_r(&secs, &mut tm).is_null() && !tm.tm_zone.is_null() {
            if let Ok(s) = std::ffi::CStr::from_ptr(tm.tm_zone).to_str() {
                if !s.is_empty() {
                    return s.to_string();
                }
            }
        }
    }
    let fallback = dt.with_timezone(&Local).format("%Z").to_string();
    if fallback.is_empty() {
        "Local".to_string()
    } else {
        fallback
    }
}

pub fn fmt_utc(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn parse_utc(ts: &str) -> Option<DateTime<Utc>> {
    if let Ok(naive) = NaiveDateTime::parse_from_str(ts, "%Y-%m-%dT%H:%M:%SZ") {
        return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
    }
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|d| d.with_timezone(&Utc))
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
        let tag = if self.source == "backfill" {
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct G7BackfillSummary {
    pub status: u8,
    pub result_code: u8,
    pub result_name: String,
    pub buffer_length: u32,
    pub buffer_crc: u16,
    pub first_sequence: u16,
    pub first_timestamp_s: u32,
    pub last_timestamp_s: u32,
    pub raw_hex: String,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

pub fn parse_glucose_4e(
    packet: &[u8],
    now: Option<DateTime<Utc>>,
) -> Result<G7GlucoseReading, ProtocolError> {
    if packet.len() < 19 {
        return Err(ProtocolError::PacketTooShort {
            kind: "0x4E glucose",
            expected: 19,
            got: packet.len(),
            hex: hex::encode(packet),
        });
    }
    let opcode = packet[0];
    if opcode != GLUCOSE_OPCODE {
        return Err(ProtocolError::UnexpectedOpcode {
            expected: GLUCOSE_OPCODE,
            got: opcode,
        });
    }
    let status = packet[1];
    let ts = u32::from_le_bytes(packet[2..6].try_into().unwrap());
    let seq = u16::from_le_bytes(packet[6..8].try_into().unwrap()) as u32;
    // packet[8..10] reserved
    let age = u16::from_le_bytes(packet[10..12].try_into().unwrap()) as u32;
    let raw_bg = u16::from_le_bytes(packet[12..14].try_into().unwrap());
    let state = packet[14];
    let raw_trend = packet[15] as i8;
    let raw_pred = u16::from_le_bytes(packet[16..18].try_into().unwrap());
    let info = packet[18];

    let display_only = (raw_bg & 0xF000) > 0 || ((info & 0x10) > 0 && raw_bg != 0xFFFF);
    let bg_val = raw_bg & 0x0FFF;
    let glucose_mgdl = if raw_bg == 0xFFFF || bg_val == 0x0FFF {
        None
    } else {
        Some(bg_val)
    };
    let glucose_mmol = glucose_mgdl.map(|g| round2(g as f64 / 18.0182));

    let trend = if raw_trend == 0x7F {
        None
    } else {
        Some(round1(raw_trend as f64 / 10.0))
    };

    let pred_val = raw_pred & 0x03FF;
    let predicted_mgdl = if raw_pred == 0xFFFF || pred_val == 0x03FF {
        None
    } else {
        Some(pred_val)
    };

    let state_name = calibration_state_name(state);
    let now_dt = now.unwrap_or_else(Utc::now);
    let reading_ts = ts.saturating_sub(age);
    let reading_dt = now_dt - Duration::seconds(age as i64);

    Ok(G7GlucoseReading {
        received_utc: fmt_utc(now_dt),
        opcode,
        status,
        timestamp_s: ts,
        sequence: Some(seq),
        age_s: age,
        glucose_mgdl,
        glucose_mmol,
        display_only,
        state_code: state,
        state_name,
        trend_mgdl_min: trend,
        trend_arrow: trend_arrow(trend).to_string(),
        predicted_mgdl,
        info,
        raw_hex: hex::encode(packet),
        source: "live".to_string(),
        reading_ts_s: Some(reading_ts),
        reading_utc: Some(fmt_utc(reading_dt)),
        sensor_address: None,
    })
}

pub fn build_backfill_request(start_time_s: u32, end_time_s: u32) -> [u8; 9] {
    let end_clamped = end_time_s.max(start_time_s);
    let mut out = [0u8; 9];
    out[0] = BACKFILL_OPCODE;
    out[1..5].copy_from_slice(&start_time_s.to_le_bytes());
    out[5..9].copy_from_slice(&end_clamped.to_le_bytes());
    out
}

pub fn parse_backfill_summary_59(packet: &[u8]) -> Result<G7BackfillSummary, ProtocolError> {
    if packet.len() < 19 {
        return Err(ProtocolError::PacketTooShort {
            kind: "0x59 backfill summary",
            expected: 19,
            got: packet.len(),
            hex: hex::encode(packet),
        });
    }
    let opcode = packet[0];
    if opcode != BACKFILL_OPCODE {
        return Err(ProtocolError::UnexpectedOpcode {
            expected: BACKFILL_OPCODE,
            got: opcode,
        });
    }
    let status = packet[1];
    let res_code = packet[2];
    let buf_len = u32::from_le_bytes(packet[3..7].try_into().unwrap());
    let buf_crc = u16::from_le_bytes(packet[7..9].try_into().unwrap());
    let first_seq = u16::from_le_bytes(packet[9..11].try_into().unwrap());
    let first_ts = u32::from_le_bytes(packet[11..15].try_into().unwrap());
    let last_ts = u32::from_le_bytes(packet[15..19].try_into().unwrap());
    Ok(G7BackfillSummary {
        status,
        result_code: res_code,
        result_name: backfill_result_name(res_code),
        buffer_length: buf_len,
        buffer_crc: buf_crc,
        first_sequence: first_seq,
        first_timestamp_s: first_ts,
        last_timestamp_s: last_ts,
        raw_hex: hex::encode(packet),
    })
}

pub fn parse_backfill_record(
    record: &[u8],
    activation_utc: DateTime<Utc>,
    sequence: Option<u32>,
    received_utc: Option<DateTime<Utc>>,
) -> Result<G7GlucoseReading, ProtocolError> {
    if record.len() != 9 {
        return Err(ProtocolError::PacketTooShort {
            kind: "9-byte backfill record",
            expected: 9,
            got: record.len(),
            hex: hex::encode(record),
        });
    }
    let ts = u32::from_le_bytes(record[0..4].try_into().unwrap());
    let raw_bg = u16::from_le_bytes(record[4..6].try_into().unwrap());
    let state = record[6];
    let flags = record[7];
    let raw_trend = record[8] as i8;

    let bg_val = raw_bg & 0x0FFF;
    let glucose_mgdl = if raw_bg == 0xFFFF || bg_val == 0x0FFF {
        None
    } else {
        Some(bg_val)
    };
    let glucose_mmol = glucose_mgdl.map(|g| round2(g as f64 / 18.0182));
    let display_only = (flags & 0x10) != 0;
    let trend = if raw_trend == 0x7F {
        None
    } else {
        Some(round1(raw_trend as f64 / 10.0))
    };
    let state_name = calibration_state_name(state);

    let now_dt = received_utc.unwrap_or_else(Utc::now);
    let sample_dt = activation_utc + Duration::seconds(ts as i64);
    let age_s = (now_dt - sample_dt).num_seconds().max(0) as u32;

    Ok(G7GlucoseReading {
        received_utc: fmt_utc(now_dt),
        opcode: BACKFILL_OPCODE,
        status: 0,
        timestamp_s: ts,
        sequence,
        age_s,
        glucose_mgdl,
        glucose_mmol,
        display_only,
        state_code: state,
        state_name,
        trend_mgdl_min: trend,
        trend_arrow: trend_arrow(trend).to_string(),
        predicted_mgdl: None,
        info: flags,
        raw_hex: hex::encode(record),
        source: "backfill".to_string(),
        reading_ts_s: Some(ts),
        reading_utc: Some(fmt_utc(sample_dt)),
        sensor_address: None,
    })
}

pub fn parse_backfill_stream(
    buffer: &[u8],
    activation_utc: DateTime<Utc>,
    first_sequence: Option<u32>,
    received_utc: Option<DateTime<Utc>>,
) -> Vec<G7GlucoseReading> {
    let mut records = Vec::with_capacity(buffer.len() / 9);
    for (idx, chunk) in buffer.chunks_exact(9).enumerate() {
        let seq = first_sequence.map(|base| base + idx as u32);
        if let Ok(rec) = parse_backfill_record(chunk, activation_utc, seq, received_utc) {
            records.push(rec);
        }
    }
    records
}

pub fn parse_battery_22(
    packet: &[u8],
    now: Option<DateTime<Utc>>,
) -> Result<G7BatteryStatus, ProtocolError> {
    if packet.len() < 8 {
        return Err(ProtocolError::PacketTooShort {
            kind: "0x22 battery status",
            expected: 8,
            got: packet.len(),
            hex: hex::encode(packet),
        });
    }
    if packet[0] != BATTERY_OPCODE {
        return Err(ProtocolError::UnexpectedOpcode {
            expected: BATTERY_OPCODE,
            got: packet[0],
        });
    }
    let status = packet[1];
    let voltage_a = u16::from_le_bytes(packet[2..4].try_into().unwrap());
    let voltage_b = u16::from_le_bytes(packet[4..6].try_into().unwrap());
    let (resistance, runtime_days, temperature_c) = if packet.len() == 10 {
        let resist = u16::from_le_bytes(packet[6..8].try_into().unwrap());
        (Some(resist), packet[8] as i32, packet[9] as i8)
    } else {
        // Dexcom G7 returns 8-byte or 13-byte responses with runtime_days at [6] and temp_c at [7]
        (None, packet[6] as i32, packet[7] as i8)
    };
    Ok(G7BatteryStatus {
        status,
        voltage_a,
        voltage_b,
        runtime_days,
        temperature_c,
        resistance,
        raw_hex: hex::encode(packet),
        updated_utc: fmt_utc(now.unwrap_or_else(Utc::now)),
    })
}

pub fn parse_version_4a(
    packet: &[u8],
    now: Option<DateTime<Utc>>,
) -> Result<G7VersionInfo, ProtocolError> {
    if packet.len() < 20 {
        return Err(ProtocolError::PacketTooShort {
            kind: "0x4A transmitter version",
            expected: 20,
            got: packet.len(),
            hex: hex::encode(packet),
        });
    }
    if packet[0] != VERSION_OPCODE {
        return Err(ProtocolError::UnexpectedOpcode {
            expected: VERSION_OPCODE,
            got: packet[0],
        });
    }
    let status = packet[1];
    let fw = format!("{}.{}.{}.{}", packet[2], packet[3], packet[4], packet[5]);
    let sw_number = u32::from_le_bytes(packet[6..10].try_into().unwrap());
    let silicon_version = u32::from_le_bytes(packet[10..14].try_into().unwrap());
    let mut serial_buf = [0u8; 8];
    serial_buf[0..6].copy_from_slice(&packet[14..20]);
    let serial_int = u64::from_le_bytes(serial_buf);

    Ok(G7VersionInfo {
        status,
        firmware_version: fw,
        sw_number,
        silicon_version,
        serial_number: serial_int.to_string(),
        raw_hex: hex::encode(packet),
        updated_utc: fmt_utc(now.unwrap_or_else(Utc::now)),
    })
}

pub fn parse_version_ext_52(
    packet: &[u8],
    now: Option<DateTime<Utc>>,
) -> Result<G7ExtendedVersionInfo, ProtocolError> {
    if packet.len() < 15 {
        return Err(ProtocolError::PacketTooShort {
            kind: "0x52 extended version",
            expected: 15,
            got: packet.len(),
            hex: hex::encode(packet),
        });
    }
    if packet[0] != VERSION_EXT_OPCODE {
        return Err(ProtocolError::UnexpectedOpcode {
            expected: VERSION_EXT_OPCODE,
            got: packet[0],
        });
    }
    let status = packet[1];
    let session_length_s = u32::from_le_bytes(packet[2..6].try_into().unwrap());
    let warmup_length_s = u16::from_le_bytes(packet[6..8].try_into().unwrap());
    let algorithm_version = u32::from_le_bytes(packet[8..12].try_into().unwrap());
    let hardware_version = packet[12];
    let max_lifetime_days = u16::from_le_bytes(packet[13..15].try_into().unwrap());
    Ok(G7ExtendedVersionInfo {
        status,
        session_length_s,
        warmup_length_s,
        algorithm_version,
        hardware_version,
        max_lifetime_days,
        raw_hex: hex::encode(packet),
        updated_utc: fmt_utc(now.unwrap_or_else(Utc::now)),
    })
}

pub fn parse_calibration_bounds_32(
    packet: &[u8],
    now: Option<DateTime<Utc>>,
) -> Result<G7CalibrationBounds, ProtocolError> {
    if packet.len() < 20 {
        return Err(ProtocolError::PacketTooShort {
            kind: "0x32 calibration bounds",
            expected: 20,
            got: packet.len(),
            hex: hex::encode(packet),
        });
    }
    if packet[0] != CAL_BOUNDS_OPCODE {
        return Err(ProtocolError::UnexpectedOpcode {
            expected: CAL_BOUNDS_OPCODE,
            got: packet[0],
        });
    }
    let status = packet[1];
    let session_number = packet[2];
    let session_signature = u32::from_le_bytes(packet[3..7].try_into().unwrap());
    let last_bg_mgdl = u16::from_le_bytes(packet[7..9].try_into().unwrap());
    let last_calibration_time_s = u32::from_le_bytes(packet[9..13].try_into().unwrap());
    let processing_status_code = packet[13];
    let calibrations_permitted = packet[14] != 0;
    let last_bg_display_code = packet[15];
    let last_processing_update_time_s = u32::from_le_bytes(packet[16..20].try_into().unwrap());

    Ok(G7CalibrationBounds {
        status,
        session_number,
        session_signature,
        last_bg_mgdl,
        last_calibration_time_s,
        processing_status_code,
        processing_status: cal_processing_status_name(processing_status_code),
        calibrations_permitted,
        last_bg_display_code,
        last_bg_display: display_type_name(last_bg_display_code),
        last_processing_update_time_s,
        raw_hex: hex::encode(packet),
        updated_utc: fmt_utc(now.unwrap_or_else(Utc::now)),
    })
}
