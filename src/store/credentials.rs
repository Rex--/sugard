//! Secret-only credentials store (`~/.sugar/credentials.json`, mode `0600`).
//!
//! Pairing codes, Tandem `derived_secret`, and Dexcom G7 `saved_key` are kept outside
//! `sugar.db` so the SQLite database can be safely queried, backed up, or shared.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tracing::warn;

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

fn default_schema_version() -> u32 {
    2
}

#[derive(Debug, Clone)]
pub struct CredentialsStore {
    pub path: PathBuf,
    lock_path: PathBuf,
}

impl CredentialsStore {
    pub fn new(path: PathBuf, lock_path: PathBuf) -> Self {
        Self { path, lock_path }
    }

    pub fn from_paths(paths: &SugarPaths) -> Self {
        Self::new(paths.credentials_json.clone(), paths.state_lock.clone())
    }

    pub fn from_data_dir(dir: &Path) -> Self {
        Self::from_paths(&SugarPaths::from_data_dir(dir))
    }

    pub fn load(&self) -> CredentialsFile {
        if !self.path.exists() {
            return CredentialsFile::default();
        }
        match fs::read_to_string(&self.path) {
            Ok(text) => match serde_json::from_str::<CredentialsFile>(&text) {
                Ok(v) => v,
                Err(err) => {
                    warn!("Could not parse {}: {}", self.path.display(), err);
                    CredentialsFile::default()
                }
            },
            Err(err) => {
                warn!("Could not read {}: {}", self.path.display(), err);
                CredentialsFile::default()
            }
        }
    }

    pub fn update<F>(&self, mutate: F) -> io::Result<CredentialsFile>
    where
        F: FnOnce(&mut CredentialsFile),
    {
        let _lk = FileLock::lock_exclusive(&self.lock_path)?;
        let mut creds = self.load();
        mutate(&mut creds);
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp = self.path.with_file_name(format!(
            ".{}.tmp.{}",
            self.path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("credentials.json"),
            std::process::id()
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        let mut payload = serde_json::to_string_pretty(&creds)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        payload.push('\n');
        file.write_all(payload.as_bytes())?;
        file.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &self.path)?;
        fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
        Ok(creds)
    }
}
