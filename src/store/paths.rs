//! Resolved filesystem layout for `~/.sugar` (or overridden `SUGAR_DATA_DIR` / CLI flags).

use std::path::{Path, PathBuf};

use crate::storage::{default_data_dir, state_path_in_dir};

#[derive(Debug, Clone)]
pub struct SugarPaths {
    pub data_dir: PathBuf,
    pub log_dir: PathBuf,
    pub state_json: PathBuf,
    pub credentials_json: PathBuf,
    pub devices_json: PathBuf,
    pub live_json: PathBuf,
    pub control_dir: PathBuf,
    pub daemon_lock: PathBuf,
    pub state_lock: PathBuf,
    pub ipc_socket: PathBuf,
    pub certs_json: PathBuf,
    pub glucose_jsonl: PathBuf,
    pub boluses_jsonl: PathBuf,
}

impl SugarPaths {
    pub fn resolve(
        data_dir: Option<&Path>,
        log_dir: Option<&Path>,
        state: Option<&Path>,
        certs: Option<&Path>,
    ) -> Self {
        let base = data_dir
            .map(PathBuf::from)
            .unwrap_or_else(default_data_dir);
        let logs = log_dir
            .map(PathBuf::from)
            .unwrap_or_else(|| base.join("logs"));
        let state_json = state
            .map(PathBuf::from)
            .unwrap_or_else(|| state_path_in_dir(&base));
        let certs_json = certs
            .map(PathBuf::from)
            .unwrap_or_else(|| base.join("certs.json"));

        let ipc_socket = std::env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|dir| PathBuf::from(dir).join("sugard.sock"))
            .unwrap_or_else(|| base.join("sugard.sock"));

        Self {
            credentials_json: base.join("credentials.json"),
            devices_json: base.join("devices.json"),
            live_json: base.join("live.json"),
            control_dir: base.join("control"),
            daemon_lock: base.join("daemon.lock"),
            state_lock: base.join(".state.lock"),
            ipc_socket,
            glucose_jsonl: logs.join("glucose.jsonl"),
            boluses_jsonl: logs.join("boluses.jsonl"),
            data_dir: base,
            log_dir: logs,
            state_json,
            certs_json,
        }
    }

    pub fn from_data_dir(dir: &Path) -> Self {
        Self::resolve(Some(dir), None, None, None)
    }

    /// Derive paths when only a legacy `state_path` is known.
    pub fn from_state_path(state_path: &Path) -> Self {
        let dir = state_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Self::resolve(Some(dir), None, Some(state_path), None)
    }
}
