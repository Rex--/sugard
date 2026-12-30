//! Split-by-volatility `StateStore` (S2) with advisory `flock` and backward-compatible `state.json`.
//!
//! Splits persisted state into:
//! - `credentials.json` (`0600`) — pairing codes, EC-JPAKE `derived_secret`, G7 `saved_key`.
//! - `devices.json` — `active_sources`, sensor metadata, Tandem history cursors & pending gaps.
//! - `live.json` — volatile telemetry & per-source link statuses (no secret rewrites).
//! - `state.json` — merged compatibility view for older `sugarbar` / scripts.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use tracing::warn;

use crate::domain::pump::{PumpState, PumpTelemetryPatch};
use crate::domain::sensor::{SensorInfoPatch, SensorState};
use crate::domain::source::SourceKind;
use crate::storage::{load_state, G7State};
use crate::store::lock::FileLock;
use crate::store::paths::SugarPaths;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SensorCredentials {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CredentialsFile {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pump_pairing_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pump_derived_secret: Option<String>,
    #[serde(default)]
    pub sensors: BTreeMap<String, SensorCredentials>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DevicesFile {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub active_sources: BTreeSet<SourceKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_sensor: Option<String>,
    #[serde(default)]
    pub sensors: BTreeMap<String, SensorState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pump_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pump_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_num: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pump_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_history_seq: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_history_seq: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_history_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_history_gaps: Vec<(u32, u32)>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LiveFile {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub active_sources: BTreeSet<SourceKind>,
    #[serde(default)]
    pub link_statuses: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pump: Option<PumpState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_utc: Option<String>,
}

fn default_schema_version() -> u32 {
    2
}

fn read_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> T {
    if !path.exists() {
        return T::default();
    }
    match fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<T>(&text) {
            Ok(v) => v,
            Err(err) => {
                warn!("Could not parse {}: {}", path.display(), err);
                T::default()
            }
        },
        Err(err) => {
            warn!("Could not read {}: {}", path.display(), err);
            T::default()
        }
    }
}

fn write_json_atomic<T: Serialize>(path: &Path, val: &T, mode: u32, fsync: bool) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_file_name(format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("json"),
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)?;
    let mut payload = serde_json::to_string_pretty(val)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    payload.push('\n');
    file.write_all(payload.as_bytes())?;
    if fsync {
        file.sync_all()?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Thread-safe, `flock`-guarded state store managing S2 split files and compat `state.json`.
#[derive(Debug, Clone)]
pub struct StateStore {
    pub paths: SugarPaths,
}

impl StateStore {
    pub fn new(paths: SugarPaths) -> Self {
        Self { paths }
    }

    pub fn from_state_path(state_path: &Path) -> Self {
        Self::new(SugarPaths::from_state_path(state_path))
    }

    fn lock(&self) -> io::Result<FileLock> {
        FileLock::lock_exclusive(&self.paths.state_lock)
    }

    /// Compute compatibility `active_source` string when one or more sources are active.
    pub fn compat_active_source(
        active_sources: &BTreeSet<SourceKind>,
        has_pump: bool,
    ) -> Option<String> {
        if active_sources.contains(&SourceKind::Tandem) && has_pump {
            Some("tandem".into())
        } else if active_sources.contains(&SourceKind::G7) {
            Some("g7".into())
        } else {
            active_sources.iter().next().map(|s| s.to_string())
        }
    }

    /// Load merged compatibility `G7State` from split S2 files if present, else legacy `state.json`.
    pub fn load_merged(&self) -> G7State {
        let has_split = self.paths.credentials_json.exists()
            || self.paths.devices_json.exists()
            || self.paths.live_json.exists();
        if !has_split {
            return load_state(&self.paths.state_json);
        }
        let creds: CredentialsFile = read_json_or_default(&self.paths.credentials_json);
        let devs: DevicesFile = read_json_or_default(&self.paths.devices_json);
        let live: LiveFile = read_json_or_default(&self.paths.live_json);
        let mut st = self.merge_parts(&creds, &devs, &live);
        // Preserve daemon_pid / pair_request if a legacy writer wrote them into state.json.
        if self.paths.state_json.exists() {
            let legacy = load_state(&self.paths.state_json);
            if st.daemon_pid.is_none() {
                st.daemon_pid = legacy.daemon_pid;
            }
            if st.pair_request.is_none() {
                st.pair_request = legacy.pair_request;
            }
        }
        st
    }

    pub fn load_credentials(&self) -> CredentialsFile {
        if self.paths.credentials_json.exists() {
            return read_json_or_default(&self.paths.credentials_json);
        }
        let legacy = load_state(&self.paths.state_json);
        Self::split_from_legacy(&legacy).0
    }

    pub fn load_devices(&self) -> DevicesFile {
        if self.paths.devices_json.exists() {
            return read_json_or_default(&self.paths.devices_json);
        }
        let legacy = load_state(&self.paths.state_json);
        Self::split_from_legacy(&legacy).1
    }

    pub fn load_live(&self) -> LiveFile {
        if self.paths.live_json.exists() {
            return read_json_or_default(&self.paths.live_json);
        }
        let legacy = load_state(&self.paths.state_json);
        Self::split_from_legacy(&legacy).2
    }

    fn split_from_legacy(st: &G7State) -> (CredentialsFile, DevicesFile, LiveFile) {
        let mut creds = CredentialsFile {
            schema_version: 2,
            ..Default::default()
        };
        let mut devs = DevicesFile {
            schema_version: 2,
            active_sensor: st.active_sensor.clone(),
            extra: st.extra.clone(),
            ..Default::default()
        };
        if let Some(ref src) = st.active_source {
            devs.active_sources.insert(SourceKind::from(src.as_str()));
        }
        for (addr, s) in &st.sensors {
            if s.code.is_some() || s.saved_key.is_some() {
                creds.sensors.insert(
                    addr.clone(),
                    SensorCredentials {
                        code: s.code.clone(),
                        saved_key: s.saved_key.clone(),
                    },
                );
            }
            let mut meta = s.clone();
            meta.code = None;
            meta.saved_key = None;
            devs.sensors.insert(addr.clone(), meta);
        }
        if let Some(ref p) = st.pump {
            creds.pump_pairing_code = p.pairing_code.clone();
            creds.pump_derived_secret = p.derived_secret.clone();
            devs.pump_address = p.address.clone();
            devs.pump_name = p.name.clone();
            devs.api_version = p.api_version.clone();
            devs.serial_num = p.serial_num;
            devs.pump_rev = p.pump_rev.clone();
            devs.last_history_seq = p.last_history_seq;
            devs.earliest_history_seq = p.earliest_history_seq;
            devs.earliest_history_utc = p.earliest_history_utc.clone();
            devs.pending_history_gaps = p.pending_history_gaps.clone();
        }
        let live = LiveFile {
            schema_version: 2,
            active_sources: devs.active_sources.clone(),
            link_statuses: BTreeMap::new(),
            pump: st.pump.clone().map(|mut p| {
                p.pairing_code = None;
                p.derived_secret = None;
                p.last_history_seq = None;
                p.earliest_history_seq = None;
                p.earliest_history_utc = None;
                p.pending_history_gaps.clear();
                p
            }),
            updated_utc: st.pump.as_ref().and_then(|p| p.updated_utc.clone()),
        };
        (creds, devs, live)
    }

    fn merge_parts(
        &self,
        creds: &CredentialsFile,
        devs: &DevicesFile,
        live: &LiveFile,
    ) -> G7State {
        let mut sensors = devs.sensors.clone();
        for (addr, sc) in &creds.sensors {
            let entry = sensors.entry(addr.clone()).or_default();
            if sc.code.is_some() {
                entry.code = sc.code.clone();
            }
            if sc.saved_key.is_some() {
                entry.saved_key = sc.saved_key.clone();
            }
        }
        let has_pump = live.pump.is_some()
            || devs.pump_address.is_some()
            || creds.pump_derived_secret.is_some()
            || creds.pump_pairing_code.is_some();
        let pump = if has_pump {
            let mut p = live.pump.clone().unwrap_or_default();
            if devs.pump_address.is_some() {
                p.address = devs.pump_address.clone();
            }
            if devs.pump_name.is_some() {
                p.name = devs.pump_name.clone();
            }
            if devs.api_version.is_some() {
                p.api_version = devs.api_version.clone();
            }
            if devs.serial_num.is_some() {
                p.serial_num = devs.serial_num;
            }
            if devs.pump_rev.is_some() {
                p.pump_rev = devs.pump_rev.clone();
            }
            if devs.last_history_seq.is_some() {
                p.last_history_seq = devs.last_history_seq;
            }
            if devs.earliest_history_seq.is_some() {
                p.earliest_history_seq = devs.earliest_history_seq;
            }
            if devs.earliest_history_utc.is_some() {
                p.earliest_history_utc = devs.earliest_history_utc.clone();
            }
            p.pending_history_gaps = devs.pending_history_gaps.clone();
            if creds.pump_pairing_code.is_some() {
                p.pairing_code = creds.pump_pairing_code.clone();
            }
            if creds.pump_derived_secret.is_some() {
                p.derived_secret = creds.pump_derived_secret.clone();
            }
            Some(p)
        } else {
            None
        };

        let mut sources = devs.active_sources.clone();
        sources.extend(live.active_sources.iter().cloned());

        G7State {
            sensors,
            active_sensor: devs.active_sensor.clone(),
            active_source: Self::compat_active_source(&sources, pump.is_some()),
            pump,
            daemon_pid: None,
            pair_request: None,
            extra: devs.extra.clone(),
        }
    }

    fn write_compat_state_json(
        &self,
        creds: &CredentialsFile,
        devs: &DevicesFile,
        live: &LiveFile,
    ) -> io::Result<()> {
        let mut compat = self.merge_parts(creds, devs, live);
        if self.paths.state_json.exists() {
            let prev = load_state(&self.paths.state_json);
            compat.daemon_pid = prev.daemon_pid;
            compat.pair_request = prev.pair_request;
        }
        write_json_atomic(&self.paths.state_json, &compat, 0o600, false)
    }

    /// Update secrets (`credentials.json`, fsynced `0600`) and refresh compat `state.json`.
    pub fn update_credentials<F>(&self, mutate: F) -> io::Result<CredentialsFile>
    where
        F: FnOnce(&mut CredentialsFile),
    {
        let _lk = self.lock()?;
        let mut creds = self.load_credentials();
        let devs = self.load_devices();
        let live = self.load_live();
        mutate(&mut creds);
        write_json_atomic(&self.paths.credentials_json, &creds, 0o600, true)?;
        self.write_compat_state_json(&creds, &devs, &live)?;
        Ok(creds)
    }

    /// Update device metadata / cursors / active sources (`devices.json`) and compat `state.json`.
    pub fn update_devices<F>(&self, mutate: F) -> io::Result<DevicesFile>
    where
        F: FnOnce(&mut DevicesFile),
    {
        let _lk = self.lock()?;
        let creds = self.load_credentials();
        let mut devs = self.load_devices();
        let live = self.load_live();
        mutate(&mut devs);
        write_json_atomic(&self.paths.devices_json, &devs, 0o600, true)?;
        self.write_compat_state_json(&creds, &devs, &live)?;
        Ok(devs)
    }

    /// Update volatile telemetry (`live.json`, non-fsynced hot write) without touching `credentials.json`.
    pub fn update_live<F>(&self, mutate: F) -> io::Result<LiveFile>
    where
        F: FnOnce(&mut LiveFile),
    {
        let _lk = self.lock()?;
        let creds = self.load_credentials();
        let devs = self.load_devices();
        let mut live = self.load_live();
        mutate(&mut live);
        write_json_atomic(&self.paths.live_json, &live, 0o600, false)?;
        self.write_compat_state_json(&creds, &devs, &live)?;
        Ok(live)
    }

    /// Apply a `PumpTelemetryPatch` cleanly across `live.json` (and static identity into `devices.json`).
    pub fn apply_pump_patch(&self, patch: &PumpTelemetryPatch) -> io::Result<()> {
        let _lk = self.lock()?;
        let creds = self.load_credentials();
        let mut devs = self.load_devices();
        let mut live = self.load_live();

        devs.active_sources.insert(SourceKind::Tandem);
        live.active_sources.insert(SourceKind::Tandem);

        let mut dev_changed = false;
        if let Some(ref v) = patch.address {
            if devs.pump_address.as_ref() != Some(v) {
                devs.pump_address = Some(v.clone());
                dev_changed = true;
            }
        }
        if let Some(ref v) = patch.name {
            if devs.pump_name.as_ref() != Some(v) {
                devs.pump_name = Some(v.clone());
                dev_changed = true;
            }
        }
        if let Some(ref v) = patch.api_version {
            if devs.api_version.as_ref() != Some(v) {
                devs.api_version = Some(v.clone());
                dev_changed = true;
            }
        }
        if let Some(v) = patch.serial_num {
            if devs.serial_num != Some(v) {
                devs.serial_num = Some(v);
                dev_changed = true;
            }
        }
        if let Some(ref v) = patch.pump_rev {
            if devs.pump_rev.as_ref() != Some(v) {
                devs.pump_rev = Some(v.clone());
                dev_changed = true;
            }
        }

        let p = live.pump.get_or_insert_with(Default::default);
        patch.apply(p);
        live.updated_utc = patch.updated_utc.clone().or_else(|| live.updated_utc.clone());

        if dev_changed || !self.paths.devices_json.exists() {
            write_json_atomic(&self.paths.devices_json, &devs, 0o600, true)?;
        }
        write_json_atomic(&self.paths.live_json, &live, 0o600, false)?;
        self.write_compat_state_json(&creds, &devs, &live)?;
        Ok(())
    }

    /// Apply a `SensorInfoPatch` to non-secret metadata in `devices.json`.
    pub fn apply_sensor_patch(&self, addr: &str, patch: &SensorInfoPatch) -> io::Result<()> {
        let up = addr.to_uppercase();
        self.update_devices(|devs| {
            devs.active_sources.insert(SourceKind::G7);
            let entry = devs.sensors.entry(up).or_default();
            patch.apply(entry);
        })?;
        Ok(())
    }

    /// Update legacy compatibility fields (`daemon_pid`, `pair_request`) in `state.json`
    /// under the advisory `flock` without clobbering newer split state files.
    pub fn update_legacy_compat<F>(&self, mutate: F) -> io::Result<G7State>
    where
        F: FnOnce(&mut G7State),
    {
        let _lk = self.lock()?;
        let mut st = load_state(&self.paths.state_json);
        mutate(&mut st);
        write_json_atomic(&self.paths.state_json, &st, 0o600, true)?;
        Ok(st)
    }

    /// Migrate legacy `state.json` (if present) into S2 split files once.
    pub fn migrate_if_needed(&self) -> io::Result<()> {
        if self.paths.credentials_json.exists()
            && self.paths.devices_json.exists()
            && self.paths.live_json.exists()
        {
            return Ok(());
        }
        if !self.paths.state_json.exists() {
            return Ok(());
        }
        let _lk = self.lock()?;
        let st = load_state(&self.paths.state_json);
        let (creds, devs, live) = Self::split_from_legacy(&st);
        if !self.paths.credentials_json.exists() {
            write_json_atomic(&self.paths.credentials_json, &creds, 0o600, true)?;
        }
        if !self.paths.devices_json.exists() {
            write_json_atomic(&self.paths.devices_json, &devs, 0o600, true)?;
        }
        if !self.paths.live_json.exists() {
            write_json_atomic(&self.paths.live_json, &live, 0o600, false)?;
        }
        Ok(())
    }
}

/// Fast read helper for `sugarbar`: reads `live.json` (with pump telemetry) or falls back to `state.json`.
pub fn load_bar_state(state_path: &Path) -> G7State {
    let paths = SugarPaths::from_state_path(state_path);
    if paths.live_json.exists() {
        let live: LiveFile = read_json_or_default(&paths.live_json);
        if live.pump.is_some() || !live.active_sources.is_empty() {
            let active_source =
                StateStore::compat_active_source(&live.active_sources, live.pump.is_some());
            return G7State {
                active_source,
                pump: live.pump,
                ..Default::default()
            };
        }
    }
    load_state(state_path)
}
