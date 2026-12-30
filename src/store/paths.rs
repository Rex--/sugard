//! Resolved filesystem layout for `~/.sugar` (or overridden `SUGAR_DATA_DIR` / CLI flags).

use std::path::{Path, PathBuf};

use crate::storage::default_data_dir;

#[derive(Debug, Clone)]
pub struct SugarPaths {
    pub data_dir: PathBuf,
    pub sugar_db: PathBuf,
    pub credentials_json: PathBuf,
    pub control_dir: PathBuf,
    pub daemon_lock: PathBuf,
    pub state_lock: PathBuf,
    pub ipc_socket: PathBuf,
    pub certs_json: PathBuf,
}

impl SugarPaths {
    pub fn resolve(data_dir: Option<&Path>, db: Option<&Path>, certs: Option<&Path>) -> Self {
        let base = data_dir
            .map(PathBuf::from)
            .unwrap_or_else(default_data_dir);
        let sugar_db = db
            .map(PathBuf::from)
            .unwrap_or_else(|| base.join("sugar.db"));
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
            control_dir: base.join("control"),
            daemon_lock: base.join("daemon.lock"),
            state_lock: base.join(".credentials.lock"),
            ipc_socket,
            data_dir: base,
            sugar_db,
            certs_json,
        }
    }

    pub fn from_data_dir(dir: &Path) -> Self {
        Self::resolve(Some(dir), None, None)
    }
}
