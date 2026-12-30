//! Shared glucose units, clinical range classification, trend arrow, and canonical colors.

pub const MGDL_PER_MMOL: f64 = 18.0182;

pub const LOW_THRESHOLD_MGDL: u16 = 70;
pub const HIGH_THRESHOLD_MGDL: u16 = 180;
pub const VHIGH_THRESHOLD_MGDL: u16 = 250;

pub const COLOR_LOW: &str = "#f38ba8"; // < 70 mg/dL (red)
pub const COLOR_OK: &str = "#a6e3a1"; // 70 - 180 mg/dL (green)
pub const COLOR_HIGH: &str = "#f9e2af"; // 181 - 250 mg/dL (yellow)
pub const COLOR_VHIGH: &str = "#cba6f7"; // > 250 mg/dL (magenta)
pub const COLOR_INFO: &str = "#89b4fa"; // warmup / informational (blue)
pub const COLOR_IOB: &str = "#89dceb"; // insulin on board (sky/cyan)
pub const COLOR_STALE: &str = "#7f849c"; // stale or missing (muted gray)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlucoseRange {
    Low,
    InRange,
    High,
    VeryHigh,
}

impl GlucoseRange {
    pub fn classify(mgdl: u16) -> Self {
        if mgdl < LOW_THRESHOLD_MGDL {
            Self::Low
        } else if mgdl <= HIGH_THRESHOLD_MGDL {
            Self::InRange
        } else if mgdl <= VHIGH_THRESHOLD_MGDL {
            Self::High
        } else {
            Self::VeryHigh
        }
    }

    pub fn hex_color(self) -> &'static str {
        match self {
            Self::Low => COLOR_LOW,
            Self::InRange => COLOR_OK,
            Self::High => COLOR_HIGH,
            Self::VeryHigh => COLOR_VHIGH,
        }
    }

    pub fn is_urgent(self) -> bool {
        matches!(self, Self::Low)
    }
}

pub fn mgdl_to_mmol(mgdl: u16) -> f64 {
    mgdl as f64 / MGDL_PER_MMOL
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

/// Nominal CGM sampling interval in seconds for a known sensor type name.
/// FreeStyle Libre 3 / 3 Plus streams every 60s (1 min); Dexcom G6/G7 & Libre 2 use 300s (5 min).
pub fn cgm_interval_seconds(sensor_type: Option<&str>) -> i64 {
    match sensor_type {
        Some(s) if s.to_ascii_lowercase().contains("libre 3") => 60,
        _ => 300,
    }
}

/// Infer effective CGM sampling interval (60s or 300s) from `sensor_type`, falling back to
/// consecutive reading epochs when `sensor_type` is absent or unrecognized.
pub fn infer_cgm_interval_seconds(sensor_type: Option<&str>, recent_epochs_s: &[i64]) -> i64 {
    if let Some(s) = sensor_type {
        let lower = s.to_ascii_lowercase();
        if lower.contains("libre 3") {
            return 60;
        }
        if lower.contains("dexcom") || lower.contains("libre 2") {
            return 300;
        }
    }
    let mut deltas: Vec<i64> = recent_epochs_s
        .windows(2)
        .map(|w| w[1] - w[0])
        .filter(|&d| (20..=600).contains(&d))
        .collect();
    if deltas.len() >= 3 {
        deltas.sort_unstable();
        if deltas[deltas.len() / 2] <= 120 {
            return 60;
        }
    }
    300
}
