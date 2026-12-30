//! File-based atomic control plane (`~/.sugar/control/*.json`) for single-writer IPC.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::domain::source::SourceKind;
use crate::domain::time::fmt_utc;

/// Atomic command submitted by CLI tools (`sugard pair`, `--cancel`, etc.) to a running daemon.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlCommand {
    PairG7 {
        code: String,
        #[serde(default)]
        exclude_addrs: Vec<String>,
        requested_utc: String,
    },
    PairPump {
        code: String,
        requested_utc: String,
    },
    CancelPair {
        #[serde(default)]
        source: Option<SourceKind>,
    },
    RefreshInfo {
        #[serde(default)]
        source: Option<SourceKind>,
    },
}

/// Atomically enqueue a command file inside `control_dir`.
pub fn enqueue_command(control_dir: &Path, cmd: &ControlCommand) -> io::Result<()> {
    fs::create_dir_all(control_dir)?;
    let now_ns = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let pid = std::process::id();
    let final_name = format!("{now_ns:020}-{pid}.json");
    let final_path = control_dir.join(&final_name);
    let tmp_path = control_dir.join(format!(".{final_name}.tmp"));

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)?;
    let payload = serde_json::to_string_pretty(cmd)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    file.write_all(payload.as_bytes())?;
    file.sync_all()?;
    fs::rename(&tmp_path, &final_path)?;
    Ok(())
}

/// Drain all queued command files in chronological filename order, removing each after reading.
pub fn drain_commands(control_dir: &Path) -> Vec<ControlCommand> {
    let Ok(entries) = fs::read_dir(control_dir) else {
        return Vec::new();
    };
    let mut paths: Vec<_> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension().and_then(|s| s.to_str()) == Some("json")
                && !p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with('.'))
        })
        .collect();
    paths.sort();

    let mut cmds = Vec::new();
    for path in paths {
        match fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<ControlCommand>(&text) {
                Ok(cmd) => cmds.push(cmd),
                Err(err) => warn!("Ignoring malformed control command {}: {}", path.display(), err),
            },
            Err(err) => warn!("Could not read control command {}: {}", path.display(), err),
        }
        let _ = fs::remove_file(&path);
    }
    cmds
}

pub fn new_pair_g7_command(code: String, exclude_addrs: Vec<String>) -> ControlCommand {
    ControlCommand::PairG7 {
        code,
        exclude_addrs,
        requested_utc: fmt_utc(Utc::now()),
    }
}

pub fn new_pair_pump_command(code: String) -> ControlCommand {
    ControlCommand::PairPump {
        code,
        requested_utc: fmt_utc(Utc::now()),
    }
}
