//! Pure domain layer: types, units, clinical ranges, dedup indices, and gap algorithms.
//!
//! Zero dependencies on `tokio`, `zbus`, cryptography, or the filesystem.

pub mod dedup;
pub mod gaps;
pub mod glucose;
pub mod pump;
pub mod reading;
pub mod sensor;
pub mod source;
pub mod time;

pub use dedup::{
    is_duplicate_bolus, is_duplicate_reading, logged_timestamps_for_sensor, sort_readings,
    BolusIndex, GlucoseReading, ReadingIndex,
};
pub use gaps::{
    add_history_gap, compute_unfetched_gaps, find_backfill_gap, merge_ranges, missing_ranges_in,
    resolve_history_gap,
};
pub use glucose::{
    cgm_interval_seconds, infer_cgm_interval_seconds, mgdl_to_mmol, trend_arrow, GlucoseRange,
    COLOR_HIGH, COLOR_INFO, COLOR_IOB, COLOR_LOW, COLOR_OK, COLOR_STALE, COLOR_VHIGH,
    HIGH_THRESHOLD_MGDL, LOW_THRESHOLD_MGDL, MGDL_PER_MMOL, VHIGH_THRESHOLD_MGDL,
};
pub use pump::{BolusEvent, PumpState, PumpTelemetry, PumpTelemetryPatch};
pub use reading::{
    fmt_volts, state_name_for_code, G7BatteryStatus, G7CalibrationBounds, G7ExtendedVersionInfo,
    G7GlucoseReading, G7VersionInfo,
};
pub use sensor::{SensorInfo, SensorInfoPatch, SensorState};
pub use source::{PairStatus, ReadingOrigin, SourceKind};
pub use time::{fmt_utc, format_duration, local_tz_abbrev, parse_utc};
