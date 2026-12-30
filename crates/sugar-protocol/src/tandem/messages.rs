//! Strictly read-only Tandem t:slim X2 / Mobi status, qualifying event, and history log decoders.
//!
//! Converts live EGV telemetry (`CurrentEGVGuiData` + `HomeScreenMirror`) and pump
//! `HistoryLog` CGM records (Dexcom G7 `typeId=399`, FreeStyle Libre 3 / 3 Plus `typeId=480`,
//! Libre 2 `typeId=372`, Dexcom G6 `typeId=256`) directly into `G7GlucoseReading` for unified
//! JSONL storage, `sugarbar`, and dashboard rendering.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use sugar_domain::{fmt_utc, trend_arrow, G7GlucoseReading};

// CurrentStatus request/response opcodes (all unsigned, strictly read-only)
pub const OP_API_VERSION_REQ: u8 = 32;
pub const OP_API_VERSION_RES: u8 = 33;
pub const OP_CURRENT_EGV_REQ: u8 = 34;
pub const OP_CURRENT_EGV_RES: u8 = 35;
pub const OP_INSULIN_STATUS_REQ: u8 = 36;
pub const OP_INSULIN_STATUS_RES: u8 = 37;
pub const OP_CURRENT_BASAL_STATUS_REQ: u8 = 40;
pub const OP_CURRENT_BASAL_STATUS_RES: u8 = 41;
pub const OP_TIME_SINCE_RESET_REQ: u8 = 54;
pub const OP_TIME_SINCE_RESET_RES: u8 = 55;
pub const OP_HOME_SCREEN_MIRROR_REQ: u8 = 56;
pub const OP_HOME_SCREEN_MIRROR_RES: u8 = 57;
pub const OP_HISTORY_LOG_STATUS_REQ: u8 = 58;
pub const OP_HISTORY_LOG_STATUS_RES: u8 = 59;
pub const OP_HISTORY_LOG_REQ: u8 = 60;
pub const OP_HISTORY_LOG_RES: u8 = 61;
pub const OP_CGM_STATUS_REQ: u8 = 80;
pub const OP_CGM_STATUS_RES: u8 = 81;
pub const OP_PUMP_VERSION_REQ: u8 = 84;
pub const OP_PUMP_VERSION_RES: u8 = 85;
pub const OP_CONTROL_IQ_IOB_REQ: u8 = 108;
pub const OP_CONTROL_IQ_IOB_RES: u8 = 109;
pub const OP_CURRENT_BATTERY_V2_REQ: u8 = 144; // -112i8
pub const OP_CURRENT_BATTERY_V2_RES: u8 = 145; // -111i8
pub const OP_LAST_BOLUS_STATUS_V2_REQ: u8 = 164; // -92i8
pub const OP_LAST_BOLUS_STATUS_V2_RES: u8 = 165; // -91i8
pub const OP_CONTROL_IQ_INFO_V2_REQ: u8 = 178; // -78i8
pub const OP_CONTROL_IQ_INFO_V2_RES: u8 = 179; // -77i8
pub const OP_CGM_STATUS_C_REQ: u8 = 204; // -52i8
pub const OP_CGM_STATUS_C_RES: u8 = 205; // -51i8
pub const OP_HISTORY_LOG_STREAM_RES: u8 = 129; // -127i8

// QualifyingEvent bitmask constants (little-endian u32 on 7B83FFF7)
pub const QE_ALERT: u32 = 1 << 0;
pub const QE_ALARM: u32 = 1 << 1;
pub const QE_CGM_ALERT: u32 = 1 << 4;
pub const QE_HOME_SCREEN_CHANGE: u32 = 1 << 5;
pub const QE_PUMP_SUSPEND: u32 = 1 << 6;
pub const QE_PUMP_RESUME: u32 = 1 << 7;
pub const QE_TIME_CHANGE: u32 = 1 << 8;
pub const QE_BASAL_CHANGE: u32 = 1 << 9;
pub const QE_BOLUS_CHANGE: u32 = 1 << 10;
pub const QE_IOB_CHANGE: u32 = 1 << 11;
pub const QE_CGM_CHANGE: u32 = 1 << 15; // 32768
pub const QE_BATTERY: u32 = 1 << 16; // 65536
pub const QE_REMAINING_INSULIN: u32 = 1 << 18; // 262144
pub const QE_CONTROL_IQ_INFO: u32 = 1 << 22; // 4194304
pub const QE_HEARTBEAT: u32 = 1 << 28; // 268435456

// History log record typeIds (low 12 bits of bytes 0..2)
pub const HL_TYPE_CGM_G6: u16 = 256;
pub const HL_TYPE_BOLUS_DELIVERY: u16 = 280;
pub const HL_TYPE_CGM_FSL2: u16 = 372;
pub const HL_TYPE_CGM_G7: u16 = 399;
pub const HL_TYPE_CGM_FSL3: u16 = 480;

#[derive(Debug, Error)]
pub enum TandemMsgError {
    #[error("unexpected payload length for {kind}: expected {expected}, got {got}")]
    BadLength {
        kind: &'static str,
        expected: usize,
        got: usize,
    },
    #[error("invalid history log stream cargo ({0} bytes)")]
    BadHistoryStream(usize),
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_i16_le(b: &[u8], off: usize) -> i16 {
    i16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_cstr(b: &[u8], off: usize, len: usize) -> String {
    let end = (off + len).min(b.len());
    let slice = &b[off..end];
    let nul = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..nul]).to_string()
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiVersion {
    pub major: u16,
    pub minor: u16,
}

impl ApiVersion {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 4 {
            return Err(TandemMsgError::BadLength {
                kind: "ApiVersionResponse",
                expected: 4,
                got: cargo.len(),
            });
        }
        Ok(Self {
            major: read_u16_le(cargo, 0),
            minor: read_u16_le(cargo, 2),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PumpVersionInfo {
    pub arm_sw_ver: u32,
    pub msp_sw_ver: u32,
    pub serial_num: u32,
    pub part_num: u32,
    pub pump_rev: String,
    pub pcba_rev: String,
    pub model_num: u32,
}

impl PumpVersionInfo {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 48 {
            return Err(TandemMsgError::BadLength {
                kind: "PumpVersionResponse",
                expected: 48,
                got: cargo.len(),
            });
        }
        Ok(Self {
            arm_sw_ver: read_u32_le(cargo, 0),
            msp_sw_ver: read_u32_le(cargo, 4),
            serial_num: read_u32_le(cargo, 16),
            part_num: read_u32_le(cargo, 20),
            pump_rev: read_cstr(cargo, 24, 8),
            pcba_rev: read_cstr(cargo, 36, 8),
            model_num: read_u32_le(cargo, 44),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSinceReset {
    /// Pump realtime clock (seconds since Jan 1, 2008).
    pub current_time_s: u32,
    /// Seconds elapsed since last pump reset.
    pub pump_time_since_reset_s: u32,
}

impl TimeSinceReset {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 8 {
            return Err(TandemMsgError::BadLength {
                kind: "TimeSinceResetResponse",
                expected: 8,
                got: cargo.len(),
            });
        }
        Ok(Self {
            current_time_s: read_u32_le(cargo, 0),
            pump_time_since_reset_s: read_u32_le(cargo, 4),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgvStatus {
    Invalid,
    Valid,
    Low,
    High,
    Unavailable,
    Unknown(u8),
}

impl EgvStatus {
    pub fn from_id(id: u8) -> Self {
        match id {
            0 => Self::Invalid,
            1 => Self::Valid,
            2 => Self::Low,
            3 => Self::High,
            4 => Self::Unavailable,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentEgvGuiData {
    pub bg_reading_ts_s: u32,
    pub cgm_reading_mgdl: u16,
    pub egv_status_id: u8,
    pub egv_status: EgvStatus,
    /// Signed rate of change byte (in 0.1 mg/dL/min on Dexcom; 0x7F = unknown).
    pub trend_rate_raw: i8,
    pub raw_hex: String,
}

impl CurrentEgvGuiData {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 8 {
            return Err(TandemMsgError::BadLength {
                kind: "CurrentEGVGuiDataResponse",
                expected: 8,
                got: cargo.len(),
            });
        }
        let status_id = cargo[6];
        Ok(Self {
            bg_reading_ts_s: read_u32_le(cargo, 0),
            cgm_reading_mgdl: read_u16_le(cargo, 4),
            egv_status_id: status_id,
            egv_status: EgvStatus::from_id(status_id),
            trend_rate_raw: cargo[7] as i8,
            raw_hex: hex::encode(cargo),
        })
    }

    /// Convert a live pump EGV + optional `HomeScreenMirror` + `TimeSinceReset` into the unified `G7GlucoseReading` schema.
    pub fn to_glucose_reading(
        &self,
        pump_current_time_s: u32,
        mirror: Option<&HomeScreenMirror>,
        cgm_status: Option<&CgmStatus>,
        pump_addr: &str,
        now: DateTime<Utc>,
    ) -> Option<G7GlucoseReading> {
        let has_valid_bg = matches!(
            self.egv_status,
            EgvStatus::Valid | EgvStatus::Low | EgvStatus::High
        ) && self.cgm_reading_mgdl > 0;

        // Determine non-glucose sensor state (warmup, expired, stopped, failed, wait) when BG unavailable
        let (state_code, state_name): (u8, String) = if has_valid_bg {
            (0x06, "OK".into())
        } else if let Some(m) = mirror {
            match m.cgm_alert_icon {
                0..=3 => (0x02, "Warmup".into()),
                11 => (0x0F, "Session Expired".into()),
                14 => (0x10, "Session Failed".into()),
                13 | 15 => (0x12, "Temporary Sensor Issue (Wait)".into()),
                _ => match cgm_status.map(|c| c.session_state) {
                    Some(0) => (0x01, "Stopped".into()),
                    Some(1) => (0x02, "Warmup".into()),
                    _ => return None,
                },
            }
        } else {
            match cgm_status.map(|c| c.session_state) {
                Some(0) => (0x01, "Stopped".into()),
                Some(1) => (0x02, "Warmup".into()),
                _ => return None,
            }
        };

        let age_s = if self.bg_reading_ts_s > 0 && pump_current_time_s >= self.bg_reading_ts_s {
            pump_current_time_s - self.bg_reading_ts_s
        } else {
            0
        };
        let reading_dt = now - Duration::seconds(age_s as i64);

        let glucose_mgdl = if has_valid_bg {
            Some(self.cgm_reading_mgdl)
        } else {
            None
        };
        let glucose_mmol = glucose_mgdl.map(|g| round2(g as f64 / 18.0182));

        let trend_mgdl_min = if has_valid_bg && self.trend_rate_raw != 0x7F {
            Some(round1(self.trend_rate_raw as f64 / 10.0))
        } else {
            None
        };

        // Prefer pump's HomeScreenMirror arrow icon when present (works identically for G7 and Libre 3 Plus!)
        let arrow = mirror
            .and_then(|m| m.trend_arrow())
            .unwrap_or_else(|| trend_arrow(trend_mgdl_min));

        // Sensor uptime estimate when CGMStatus reports sensor_started_ts_s
        let sensor_uptime_s = cgm_status
            .filter(|c| c.sensor_started_ts_s > 0 && pump_current_time_s >= c.sensor_started_ts_s)
            .map(|c| pump_current_time_s - c.sensor_started_ts_s)
            .unwrap_or(self.bg_reading_ts_s);

        Some(G7GlucoseReading {
            received_utc: fmt_utc(now),
            opcode: OP_CURRENT_EGV_RES,
            status: self.egv_status_id,
            timestamp_s: sensor_uptime_s,
            sequence: None,
            age_s,
            glucose_mgdl,
            glucose_mmol,
            display_only: false,
            state_code,
            state_name,
            trend_mgdl_min,
            trend_arrow: arrow.to_string(),
            predicted_mgdl: None,
            info: 0,
            raw_hex: self.raw_hex.clone(),
            source: "pump".to_string(),
            is_backfill: false,
            reading_ts_s: Some(self.bg_reading_ts_s),
            reading_utc: Some(fmt_utc(reading_dt)),
            sensor_address: Some(pump_addr.to_uppercase()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeScreenMirror {
    pub cgm_trend_icon: u8,
    pub cgm_alert_icon: u8,
    pub basal_status_icon: u8,
    pub ap_control_state_icon: u8,
    pub remaining_insulin_plus: bool,
    pub cgm_display_data: bool,
}

impl HomeScreenMirror {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 9 {
            return Err(TandemMsgError::BadLength {
                kind: "HomeScreenMirrorResponse",
                expected: 9,
                got: cargo.len(),
            });
        }
        Ok(Self {
            cgm_trend_icon: cargo[0],
            cgm_alert_icon: cargo[1],
            basal_status_icon: cargo[5],
            ap_control_state_icon: cargo[6],
            remaining_insulin_plus: cargo[7] != 0,
            cgm_display_data: cargo[8] != 0,
        })
    }

    /// Map Tandem `CGMTrendIcon` ordinal to our standard arrow strings.
    pub fn trend_arrow(&self) -> Option<&'static str> {
        match self.cgm_trend_icon {
            1 => Some("↑↑"),
            2 => Some("↑"),
            3 => Some("↗"),
            4 => Some("→"),
            5 => Some("↘"),
            6 => Some("↓"),
            7 => Some("↓↓"),
            _ => None,
        }
    }

    pub fn ap_control_state_name(&self) -> &'static str {
        match self.ap_control_state_icon {
            0 => "Active",
            1 => "Basal Suspended",
            2 => "Increasing Basal",
            3 => "Attenuating Basal",
            200 => "Off",
            _ => "Unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgmStatus {
    /// 0=STOPPED, 1=START_PENDING, 2=ACTIVE, 3=STOP_PENDING
    pub session_state: u8,
    pub last_calibration_ts_s: u32,
    pub sensor_started_ts_s: u32,
    /// 0=UNAVAILABLE, 1=ERROR, 2=EXPIRED, 3=OK, 4=OUT_OF_RANGE
    pub tx_battery_status: u8,
}

impl CgmStatus {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 10 {
            return Err(TandemMsgError::BadLength {
                kind: "CGMStatusResponse",
                expected: 10,
                got: cargo.len(),
            });
        }
        Ok(Self {
            session_state: cargo[0],
            last_calibration_ts_s: read_u32_le(cargo, 1),
            sensor_started_ts_s: read_u32_le(cargo, 5),
            tx_battery_status: cargo[9],
        })
    }

    pub fn session_state_name(&self) -> &'static str {
        match self.session_state {
            0 => "Stopped",
            1 => "Starting",
            2 => "Active",
            3 => "Stopping",
            _ => "Unknown",
        }
    }
}

/// Extended CGM status (`CGMStatusCResponse`, opCode 205, 24 bytes, API >= 3.8).
/// Includes exact sensor type, session duration, time remaining, grace period, and warmup countdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgmStatusC {
    pub session_state: u8,
    pub last_calibration_ts_s: u32,
    pub sensor_started_ts_s: u32,
    pub tx_battery_status: u8,
    pub session_duration_s: u32,
    pub session_time_remaining_s: u32,
    /// 0=N/A, 1=Dexcom G6, 2=Libre 2, 3=Dexcom G7, 4=Libre 3+
    pub sensor_type_id: u8,
    pub grace_period: bool,
    pub warmup_duration_s: u16,
    pub warmup_remaining_s: u16,
}

impl CgmStatusC {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 24 {
            return Err(TandemMsgError::BadLength {
                kind: "CGMStatusCResponse",
                expected: 24,
                got: cargo.len(),
            });
        }
        Ok(Self {
            session_state: cargo[0],
            last_calibration_ts_s: read_u32_le(cargo, 1),
            sensor_started_ts_s: read_u32_le(cargo, 5),
            tx_battery_status: cargo[9],
            session_duration_s: read_u32_le(cargo, 10),
            session_time_remaining_s: read_u32_le(cargo, 14),
            sensor_type_id: cargo[18],
            grace_period: cargo[19] != 0,
            warmup_duration_s: read_u16_le(cargo, 20),
            warmup_remaining_s: read_u16_le(cargo, 22),
        })
    }

    pub fn to_basic(&self) -> CgmStatus {
        CgmStatus {
            session_state: self.session_state,
            last_calibration_ts_s: self.last_calibration_ts_s,
            sensor_started_ts_s: self.sensor_started_ts_s,
            tx_battery_status: self.tx_battery_status,
        }
    }

    pub fn session_state_name(&self) -> &'static str {
        self.to_basic().session_state_name()
    }

    pub fn sensor_type_name(&self) -> Option<&'static str> {
        match self.sensor_type_id {
            1 => Some("Dexcom G6"),
            2 => Some("Libre 2"),
            3 => Some("Dexcom G7"),
            4 => Some("Libre 3+"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlIqIob {
    pub mudaliar_iob_milliunits: u32,
    pub time_remaining_s: u32,
    pub mudaliar_total_iob_milliunits: u32,
    pub swan_6hr_iob_milliunits: u32,
    pub iob_type: u8, // 0=MUDALIAR, 1=SWAN_6HR
}

impl ControlIqIob {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 17 {
            return Err(TandemMsgError::BadLength {
                kind: "ControlIQIOBResponse",
                expected: 17,
                got: cargo.len(),
            });
        }
        Ok(Self {
            mudaliar_iob_milliunits: read_u32_le(cargo, 0),
            time_remaining_s: read_u32_le(cargo, 4),
            mudaliar_total_iob_milliunits: read_u32_le(cargo, 8),
            swan_6hr_iob_milliunits: read_u32_le(cargo, 12),
            iob_type: cargo[16],
        })
    }

    pub fn displayed_iob_units(&self) -> f64 {
        let mu = match self.iob_type {
            0 => self.mudaliar_iob_milliunits,
            1 => self.swan_6hr_iob_milliunits,
            _ => self.mudaliar_iob_milliunits.max(self.swan_6hr_iob_milliunits),
        };
        round2(mu as f64 / 1000.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PumpBatteryV2 {
    pub battery_abc: u8,
    pub battery_pct: u8,
    pub charging: bool,
}

impl PumpBatteryV2 {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 3 {
            return Err(TandemMsgError::BadLength {
                kind: "CurrentBatteryV2Response",
                expected: 11,
                got: cargo.len(),
            });
        }
        Ok(Self {
            battery_abc: cargo[0],
            battery_pct: cargo[1],
            charging: cargo[2] == 1,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InsulinStatus {
    pub remaining_units: u16,
    pub is_estimate: bool,
    pub low_threshold_units: u8,
}

impl InsulinStatus {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 4 {
            return Err(TandemMsgError::BadLength {
                kind: "InsulinStatusResponse",
                expected: 4,
                got: cargo.len(),
            });
        }
        Ok(Self {
            remaining_units: read_u16_le(cargo, 0),
            is_estimate: cargo[2] != 0,
            low_threshold_units: cargo[3],
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentBasalStatus {
    /// Profile scheduled basal rate in milliunits/hour (divide by 1000 for u/hr).
    pub profile_basal_milliunits_hr: u32,
    /// Actual active basal rate in milliunits/hour (reflects Control-IQ / temp rate / suspend).
    pub current_basal_milliunits_hr: u32,
    pub basal_modified_bitmask: u8,
}

impl CurrentBasalStatus {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 9 {
            return Err(TandemMsgError::BadLength {
                kind: "CurrentBasalStatusResponse",
                expected: 9,
                got: cargo.len(),
            });
        }
        Ok(Self {
            profile_basal_milliunits_hr: read_u32_le(cargo, 0),
            current_basal_milliunits_hr: read_u32_le(cargo, 4),
            basal_modified_bitmask: cargo[8],
        })
    }

    pub fn current_rate_u_hr(&self) -> f64 {
        round2(self.current_basal_milliunits_hr as f64 / 1000.0)
    }

    pub fn profile_rate_u_hr(&self) -> f64 {
        round2(self.profile_basal_milliunits_hr as f64 / 1000.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastBolusStatusV2 {
    pub status: u8,
    pub bolus_id: u16,
    /// Pump epoch seconds (Jan 1, 2008).
    pub timestamp_s: u32,
    /// Delivered insulin volume in milliunits.
    pub delivered_milliunits: u32,
    pub bolus_status_id: u8,
    pub bolus_source_id: u8,
    pub requested_milliunits: u32,
}

impl LastBolusStatusV2 {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 24 {
            return Err(TandemMsgError::BadLength {
                kind: "LastBolusStatusV2Response",
                expected: 24,
                got: cargo.len(),
            });
        }
        Ok(Self {
            status: cargo[0],
            bolus_id: read_u16_le(cargo, 1),
            timestamp_s: read_u32_le(cargo, 5),
            delivered_milliunits: read_u32_le(cargo, 9),
            bolus_status_id: cargo[13],
            bolus_source_id: cargo[14],
            requested_milliunits: read_u32_le(cargo, 20),
        })
    }

    pub fn delivered_units(&self) -> f64 {
        round2(self.delivered_milliunits as f64 / 1000.0)
    }

    pub fn is_auto_bolus(&self) -> bool {
        self.bolus_source_id == 7
    }
}

/// Completed bolus entry parsed from a 26-byte `BolusDeliveryHistoryLog` (`typeId = 280`).
#[derive(Debug, Clone, PartialEq)]
pub struct TandemBolusHistoryEntry {
    pub pump_time_s: u32,
    pub seq_num: u32,
    pub bolus_id: u16,
    /// 0 = COMPLETED, 1 = STARTED
    pub delivery_status: u8,
    /// 7 = Control-IQ Auto-Bolus, 1 = GUI, 0 = Quick Bolus, 8 = Remote BLE
    pub bolus_source: u8,
    pub delivered_milliunits: u16,
}

impl TandemBolusHistoryEntry {
    pub fn delivered_units(&self) -> f64 {
        round2(self.delivered_milliunits as f64 / 1000.0)
    }

    pub fn is_auto_bolus(&self) -> bool {
        self.bolus_source == 7
    }

    pub fn to_bolus_event(
        &self,
        pump_current_time_s: u32,
        now: DateTime<Utc>,
    ) -> sugar_domain::BolusEvent {
        let age_s = pump_current_time_s.saturating_sub(self.pump_time_s) as i64;
        let dt = now - Duration::seconds(age_s);
        sugar_domain::BolusEvent {
            timestamp_utc: fmt_utc(dt),
            bolus_id: self.bolus_id,
            units: self.delivered_units(),
            is_auto_bolus: self.is_auto_bolus(),
            source: Some(if self.is_auto_bolus() {
                "auto".into()
            } else {
                "manual".into()
            }),
        }
    }
}

/// Parse a 26-byte `HistoryLog` record if it is a COMPLETED `BolusDeliveryHistoryLog` (`typeId = 280`).
pub fn parse_bolus_history_log_record(raw: &[u8; 26]) -> Option<TandemBolusHistoryEntry> {
    let type_id = read_u16_le(raw, 0) & 0x0FFF;
    if type_id != HL_TYPE_BOLUS_DELIVERY {
        return None;
    }
    let delivery_status = raw[12];
    let delivered_milliunits = read_u16_le(raw, 24);
    // Only return COMPLETED (0) boluses with nonzero delivered volume so each bolus appears once
    if delivery_status != 0 || delivered_milliunits == 0 {
        return None;
    }
    Some(TandemBolusHistoryEntry {
        pump_time_s: read_u32_le(raw, 2),
        seq_num: read_u32_le(raw, 6),
        bolus_id: read_u16_le(raw, 10),
        delivery_status,
        bolus_source: raw[14],
        delivered_milliunits,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlIqInfoV2 {
    pub closed_loop_enabled: bool,
    pub user_mode_id: u8, // 0=Standard, 1=Sleep, 2=Exercise
    pub control_state_type: u8,
}

impl ControlIqInfoV2 {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 19 {
            return Err(TandemMsgError::BadLength {
                kind: "ControlIQInfoV2Response",
                expected: 19,
                got: cargo.len(),
            });
        }
        Ok(Self {
            closed_loop_enabled: cargo[0] != 0,
            user_mode_id: cargo[5],
            control_state_type: cargo[9],
        })
    }

    pub fn mode_label(&self) -> &'static str {
        if !self.closed_loop_enabled {
            return "Off";
        }
        match self.user_mode_id {
            0 => "Standard",
            1 => "Sleep",
            2 => "Exercise",
            _ => "Active",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryLogStatus {
    pub num_entries: u32,
    pub first_seq: u32,
    pub last_seq: u32,
}

impl HistoryLogStatus {
    pub fn parse(cargo: &[u8]) -> Result<Self, TandemMsgError> {
        if cargo.len() < 12 {
            return Err(TandemMsgError::BadLength {
                kind: "HistoryLogStatusResponse",
                expected: 12,
                got: cargo.len(),
            });
        }
        Ok(Self {
            num_entries: read_u32_le(cargo, 0),
            first_seq: read_u32_le(cargo, 4),
            last_seq: read_u32_le(cargo, 8),
        })
    }
}

/// Build the 5-byte cargo for `HistoryLogRequest` (`opCode = 60`).
pub fn build_history_log_request_cargo(start_seq: u32, count: u8) -> [u8; 5] {
    let mut out = [0u8; 5];
    out[0..4].copy_from_slice(&start_seq.to_le_bytes());
    out[4] = count;
    out
}

/// Parsed CGM entry extracted from a 26-byte Tandem `HistoryLog` record (G7, FSL3/Libre 3+, FSL2, or G6).
#[derive(Debug, Clone, PartialEq)]
pub struct TandemCgmHistoryEntry {
    pub type_id: u16,
    pub sensor_kind: &'static str,
    pub pump_time_s: u32,
    pub seq_num: u32,
    pub egv_timestamp_s: u32,
    pub glucose_mgdl: Option<u16>,
    pub trend_mgdl_min: Option<f64>,
    pub algorithm_state: u8,
    pub rssi: i8,
    pub is_backfill: bool,
    pub raw_hex: String,
}

/// Decode a `HistoryLogStreamResponse` (`opCode = 0x81`) cargo into raw 26-byte records.
pub fn parse_history_log_stream_raw(cargo: &[u8]) -> Result<(u8, Vec<[u8; 26]>), TandemMsgError> {
    if cargo.len() < 2 {
        return Err(TandemMsgError::BadHistoryStream(cargo.len()));
    }
    let count = cargo[0] as usize;
    let stream_id = cargo[1];
    if cargo.len() != 2 + count * 26 {
        return Err(TandemMsgError::BadHistoryStream(cargo.len()));
    }
    let mut records = Vec::with_capacity(count);
    for i in 0..count {
        let start = 2 + i * 26;
        let mut rec = [0u8; 26];
        rec.copy_from_slice(&cargo[start..start + 26]);
        records.push(rec);
    }
    Ok((stream_id, records))
}

/// Parse a single 26-byte `HistoryLog` record if it is a CGM glucose sample (G7, Libre 3/3+, Libre 2, or G6).
pub fn parse_cgm_history_log_record(raw: &[u8; 26]) -> Option<TandemCgmHistoryEntry> {
    let type_id = read_u16_le(raw, 0) & 0x0FFF;
    let pump_time_s = read_u32_le(raw, 2);
    let seq_num = read_u32_le(raw, 6);

    match type_id {
        // Dexcom G7 (`typeId = 399`) and Dexcom G6 (`typeId = 256`)
        HL_TYPE_CGM_G7 | HL_TYPE_CGM_G6 => {
            let status = read_u16_le(raw, 10);
            let data_type = raw[12];
            let rate_raw = raw[13] as i8;
            let alg_state = raw[14];
            let rssi = raw[15] as i8;
            let bg = read_u16_le(raw, 16);
            let egv_ts = read_u32_le(raw, 18);

            // GlucoseValueStatus: 0=NORMAL, 1=HIGH, 2=LOW, 6=DO_NOT_SHOW
            let glucose_mgdl = if status != 6 && bg > 0 && bg < 0x0FFF {
                Some(bg)
            } else {
                None
            };
            let trend_mgdl_min = if rate_raw != 0x7F {
                Some(round1(rate_raw as f64 / 10.0))
            } else {
                None
            };
            Some(TandemCgmHistoryEntry {
                type_id,
                sensor_kind: if type_id == HL_TYPE_CGM_G7 {
                    "Dexcom G7"
                } else {
                    "Dexcom G6"
                },
                pump_time_s,
                seq_num,
                egv_timestamp_s: egv_ts,
                glucose_mgdl,
                trend_mgdl_min,
                algorithm_state: alg_state,
                rssi,
                is_backfill: (data_type & 0x02) != 0,
                raw_hex: hex::encode(raw),
            })
        }
        // FreeStyle Libre 3 / 3 Plus (`typeId = 480`) and Libre 2 (`typeId = 372`)
        HL_TYPE_CGM_FSL3 | HL_TYPE_CGM_FSL2 => {
            let status = raw[10];
            let data_type = raw[11];
            let rate_raw = read_i16_le(raw, 12);
            let alg_state = raw[14];
            let rssi = raw[15] as i8;
            let bg = read_u16_le(raw, 16);
            let egv_ts = read_u32_le(raw, 18);
            let info_mask = read_u16_le(raw, 22);

            let no_egv = (info_mask & 16) != 0;
            // GlucoseValueStatus: 0=PRECISE_VALUE, 1=SPECIAL_HIGH, 2=SPECIAL_LOW
            let glucose_mgdl = if !no_egv && status <= 2 && bg > 0 && bg < 0x0FFF {
                Some(bg)
            } else {
                None
            };
            // Rate in 0.1 mg/dL/min (same scale as Dexcom G7 in Tandem logs, e.g. 13 = +1.3 mg/dL/min)
            // Tandem writes i16::MIN (-32768) / i16::MAX (32767) / 0x7F when trend rate is unavailable.
            let trend_mgdl_min =
                if rate_raw != i16::MIN && rate_raw != i16::MAX && rate_raw != 0x7F {
                    Some(round1(rate_raw as f64 / 10.0))
                } else {
                    None
                };
            Some(TandemCgmHistoryEntry {
                type_id,
                sensor_kind: if type_id == HL_TYPE_CGM_FSL3 {
                    "Libre 3+"
                } else {
                    "Libre 2"
                },
                pump_time_s,
                seq_num,
                egv_timestamp_s: egv_ts,
                glucose_mgdl,
                trend_mgdl_min,
                algorithm_state: alg_state,
                rssi,
                is_backfill: (data_type & 0x02) != 0,
                raw_hex: hex::encode(raw),
            })
        }
        _ => None,
    }
}

impl TandemCgmHistoryEntry {
    /// Convert a pump CGM `HistoryLog` entry into the unified `G7GlucoseReading` schema.
    pub fn to_glucose_reading(
        &self,
        pump_current_time_s: u32,
        pump_addr: &str,
        now: DateTime<Utc>,
    ) -> G7GlucoseReading {
        let ts = if self.egv_timestamp_s > 0 {
            self.egv_timestamp_s
        } else {
            self.pump_time_s
        };
        let age_s = pump_current_time_s.saturating_sub(ts);
        let reading_dt = now - Duration::seconds(age_s as i64);

        let (state_code, state_name): (u8, String) = if self.glucose_mgdl.is_some() {
            (0x06, "OK".into())
        } else if self.algorithm_state == 2 {
            (0x02, "Warmup".into())
        } else {
            (0x12, "Temporary Sensor Issue (Wait)".into())
        };

        G7GlucoseReading {
            received_utc: fmt_utc(now),
            opcode: OP_HISTORY_LOG_STREAM_RES,
            status: 0,
            timestamp_s: ts,
            sequence: Some(self.seq_num),
            age_s,
            glucose_mgdl: self.glucose_mgdl,
            glucose_mmol: self.glucose_mgdl.map(|g| round2(g as f64 / 18.0182)),
            display_only: false,
            state_code,
            state_name,
            trend_mgdl_min: self.trend_mgdl_min,
            trend_arrow: trend_arrow(self.trend_mgdl_min).to_string(),
            predicted_mgdl: None,
            info: 0,
            raw_hex: self.raw_hex.clone(),
            source: "pump_history".to_string(),
            is_backfill: true,
            reading_ts_s: Some(ts),
            reading_utc: Some(fmt_utc(reading_dt)),
            sensor_address: Some(pump_addr.to_uppercase()),
        }
    }
}

/// Decode a 4-byte little-endian `QUALIFYING_EVENTS` notification bitmask.
pub fn parse_qualifying_events(raw: &[u8]) -> u32 {
    if raw.len() < 4 {
        return 0;
    }
    read_u32_le(raw, 0)
}
