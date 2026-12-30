//! Sensor lifecycle state and cross-source sensor metadata types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::reading::{
    G7BatteryStatus, G7CalibrationBounds, G7ExtendedVersionInfo, G7VersionInfo,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SensorState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<G7VersionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_ext: Option<G7ExtendedVersionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery: Option<G7BatteryStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calibration: Option<G7CalibrationBounds>,
    /// Preserve any extra fields written by future or Python versions.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Architecture-level alias for `SensorState`.
pub type SensorInfo = SensorState;

/// Partial update to a sensor entry returned by G7 sessions/drivers.
#[derive(Debug, Clone, Default)]
pub struct SensorInfoPatch {
    pub name: Option<String>,
    pub code: Option<String>,
    pub version: Option<G7VersionInfo>,
    pub version_ext: Option<G7ExtendedVersionInfo>,
    pub battery: Option<G7BatteryStatus>,
    pub calibration: Option<G7CalibrationBounds>,
    pub updated_utc: Option<String>,
}

impl SensorInfoPatch {
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.code.is_none()
            && self.version.is_none()
            && self.version_ext.is_none()
            && self.battery.is_none()
            && self.calibration.is_none()
    }

    pub fn apply(&self, entry: &mut SensorState) {
        if let Some(ref v) = self.name {
            entry.name = Some(v.clone());
        }
        if let Some(ref v) = self.code {
            entry.code = Some(v.clone());
        }
        if let Some(ref v) = self.version {
            entry.version = Some(v.clone());
        }
        if let Some(ref v) = self.version_ext {
            entry.version_ext = Some(v.clone());
        }
        if let Some(ref v) = self.battery {
            entry.battery = Some(v.clone());
        }
        if let Some(ref v) = self.calibration {
            entry.calibration = Some(v.clone());
        }
        if let Some(ref v) = self.updated_utc {
            entry.updated_utc = Some(v.clone());
        }
    }
}
