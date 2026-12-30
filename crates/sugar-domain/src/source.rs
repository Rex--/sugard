//! Typed source, reading origin, and pairing status enums with string-compatible serde.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Physical BLE data source backend.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceKind {
    Tandem,
    G7,
    Other(String),
}

impl SourceKind {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Tandem => "tandem",
            Self::G7 => "g7",
            Self::Other(s) => s.as_str(),
        }
    }

    pub fn is_tandem(&self) -> bool {
        matches!(self, Self::Tandem)
    }

    pub fn is_g7(&self) -> bool {
        matches!(self, Self::G7)
    }
}

impl fmt::Display for SourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SourceKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tandem" | "pump" => Ok(Self::Tandem),
            "g7" | "dexcom" | "dexcom-g7" => Ok(Self::G7),
            "" => Err("empty source name".into()),
            other => Ok(Self::Other(other.to_string())),
        }
    }
}

impl From<&str> for SourceKind {
    fn from(s: &str) -> Self {
        Self::from_str(s).unwrap_or_else(|_| Self::Other(s.to_string()))
    }
}

impl Serialize for SourceKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SourceKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self::from(s.as_str()))
    }
}

/// Origin of a glucose reading within a source backend.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReadingOrigin {
    Live,
    Backfill,
    Pump,
    PumpHistory,
    Other(String),
}

impl ReadingOrigin {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Live => "live",
            Self::Backfill => "backfill",
            Self::Pump => "pump",
            Self::PumpHistory => "pump_history",
            Self::Other(s) => s.as_str(),
        }
    }

    pub fn is_pump(&self) -> bool {
        matches!(self, Self::Pump | Self::PumpHistory)
    }

    pub fn is_backfill(&self) -> bool {
        matches!(self, Self::Backfill | Self::PumpHistory)
    }
}

impl fmt::Display for ReadingOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&str> for ReadingOrigin {
    fn from(s: &str) -> Self {
        match s {
            "live" => Self::Live,
            "backfill" => Self::Backfill,
            "pump" => Self::Pump,
            "pump_history" => Self::PumpHistory,
            other => Self::Other(other.to_string()),
        }
    }
}

/// Pairing state machine status serialized in compatible string form.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PairStatus {
    #[default]
    Pending,
    Scanning,
    Connecting,
    Bonded,
    Failed,
    Cancelled,
    Other(String),
}

impl PairStatus {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Pending => "pending",
            Self::Scanning => "scanning",
            Self::Connecting => "connecting",
            Self::Bonded => "bonded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Other(s) => s.as_str(),
        }
    }

    pub fn is_active(&self) -> bool {
        matches!(self, Self::Pending | Self::Scanning | Self::Connecting)
    }
}

impl From<&str> for PairStatus {
    fn from(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "scanning" => Self::Scanning,
            "connecting" => Self::Connecting,
            "bonded" => Self::Bonded,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            other => Self::Other(other.to_string()),
        }
    }
}
