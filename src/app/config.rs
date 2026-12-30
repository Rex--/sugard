//! Application runtime configuration resolved from CLI/environment.

use std::time::Duration;

use crate::domain::source::SourceKind;
use crate::storage::BackfillMode;
use crate::store::SugarPaths;

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub sources: Vec<SourceKind>,
    pub adapter_path: String,
    pub paths: SugarPaths,
    pub backfill: BackfillMode,
    pub log_max_bytes: u64,
    pub log_backups: usize,
    pub scan_timeout: Duration,
    pub force_fresh: bool,
    pub refresh_info: bool,
    pub once: bool,
    pub retry_on_error: bool,
    pub daemon: bool,
    pub dashboard: bool,
    pub use_mmol: bool,
    pub code: Option<String>,
    pub name: Option<String>,
    pub address: Option<String>,
}

/// Parse `--source` values: `"tandem"`, `"g7"`, `"tandem,g7"`, or `"all"`.
pub fn parse_sources(raw: &str) -> Result<Vec<SourceKind>, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed == "all" || trimmed == "both" {
        return Ok(vec![SourceKind::Tandem, SourceKind::G7]);
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let kind = match p {
            "tandem" | "pump" => SourceKind::Tandem,
            "g7" | "dexcom" | "dexcom-g7" => SourceKind::G7,
            other => {
                return Err(format!(
                    "unknown source '{other}' (expected 'tandem', 'g7', 'tandem,g7', or 'all')"
                ));
            }
        };
        if !out.contains(&kind) {
            out.push(kind);
        }
    }
    if out.is_empty() {
        return Err("at least one source must be specified".into());
    }
    Ok(out)
}
