//! `sugard` — Pure-Rust Linux BLE glucose & insulin-pump daemon and live terminal dashboard.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Notify;
use tokio::time::sleep;
use tracing::{debug, error, info, warn};
use zbus::Connection;

use sugard::ble::{
    disconnect_bluez_device, lookup_paired_bluez_device, read_once_from_device,
    remove_bluez_device, stop_discovery, wait_for_sensor, BleError, BluezPairingAgent,
    ReadSessionOptions, DEFAULT_ADAPTER_PATH,
};
use sugard::dashboard::{
    format_live_frame_sized, format_mmss, is_stdout_tty, render_dashboard, terminal_size,
    DashboardMeta, DashboardOptions, ENTER_ALT_SCREEN, EXIT_ALT_SCREEN,
};
use sugard::keks::KeksCertBundle;
use sugard::protocol::{fmt_utc, parse_utc, G7GlucoseReading};
use sugard::storage::{
    add_history_gap, compute_unfetched_gaps, default_data_dir, file_sig, is_health_stale,
    load_boluses, load_jsonl_readings, load_state, merge_and_write_boluses, merge_and_write_jsonl,
    repack_boluses_by_size, repack_jsonl_by_size, resolve_history_gap, resolve_saved_sensor,
    state_path_in_dir, update_state, BackfillMode, BolusEvent, PairRequest, PumpState,
    DEFAULT_LOG_BACKUPS, DEFAULT_LOG_MAX_BYTES, HEALTH_REFRESH_SECONDS, MAX_MEMORY_BOLUSES,
    MAX_MEMORY_READINGS,
};
use sugard::tandem::ble::{wait_for_tandem_pump, TandemHistorySync, TandemSession};

/// Update `last_history_seq` and record any un-fetched sub-ranges left behind by an
/// interrupted or capped forward `HistoryLog` sync so they are automatically retried.
fn record_forward_sync_gaps(p: &mut PumpState, sync: &TandemHistorySync) -> Vec<(u32, u32)> {
    let mut added = Vec::new();
    if let Some(ls) = sync.last_seq {
        p.last_history_seq = Some(match p.last_history_seq {
            Some(prev) => prev.max(ls),
            None => ls,
        });
        if let (Some(req_lo), Some(req_hi)) = (sync.requested_lo_seq, sync.requested_hi_seq) {
            for (glo, ghi) in compute_unfetched_gaps(req_lo, req_hi, sync.first_seq, sync.last_seq)
            {
                add_history_gap(&mut p.pending_history_gaps, glo, ghi);
                added.push((glo, ghi));
            }
        }
    }
    added
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DataSource {
    /// Direct read-only BLE to Tandem t:slim X2 / Mobi pump (works with Dexcom G7, Libre 3+, Libre 2, G6)
    Tandem,
    /// Direct read-only BLE to Dexcom G7 sensor (Smartphone slot 0x02)
    G7,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Pair a new Dexcom G7 sensor (4-digit code) or Tandem pump (6-digit code / --pump)
    Pair {
        /// Pairing code: 4 digits for Dexcom G7 sensor, or 6 digits for Tandem t:slim X2 pump
        code: Option<String>,

        /// Pair a Tandem insulin pump (auto-enabled when a 6-digit code is given)
        #[arg(long)]
        pump: bool,

        /// Cancel an active pairing request in the running daemon
        #[arg(long)]
        cancel: bool,

        /// Allow re-pairing the currently active sensor MAC instead of excluding it during discovery
        #[arg(long)]
        include_current: bool,

        /// Maximum seconds to wait for pairing before returning (default: 600)
        #[arg(long, default_value_t = 600)]
        timeout: u64,
    },
}

#[derive(Debug, Parser)]
#[command(
    name = "sugard",
    version,
    about = "Read live glucose, backfill, and telemetry from a Dexcom G7 or Tandem t:slim X2 pump over Linux BlueZ."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// BLE data source backend (default: tandem)
    #[arg(long, value_enum, default_value_t = DataSource::Tandem)]
    pub source: DataSource,

    /// Pairing code (6-digit Tandem pump code or 4-digit Dexcom G7 code; optional once cached in state.json)
    #[arg(long, env = "SUGAR_CODE")]
    pub code: Option<String>,

    /// Optional BLE device name; auto-discovered if omitted
    #[arg(long)]
    pub name: Option<String>,

    /// Optional BLE MAC address; auto-discovered from --code / state.json
    #[arg(long)]
    pub address: Option<String>,

    /// Base data directory for state.json, certs.json, and logs/ (default: ~/.sugar)
    #[arg(long, env = "SUGAR_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Path to Dexcom G7 KEKS certs.json (default: <data-dir>/certs.json; only needed for --source g7)
    #[arg(long, env = "SUGAR_CERTS")]
    pub certs: Option<PathBuf>,

    /// Path to persistent auth key & telemetry cache (default: <data-dir>/state.json)
    #[arg(long, env = "SUGAR_STATE")]
    pub state: Option<PathBuf>,

    /// Backfill window: 'all'/'max' (full source history; default), '0'/'off' to disable, or duration (e.g. 1440, 24h, 7d)
    #[arg(long, default_value_t = BackfillMode::All)]
    pub backfill: BackfillMode,

    /// Read-only live dashboard watching glucose.jsonl (default when no BLE mode flag is passed)
    #[arg(long)]
    pub watch: bool,

    /// Run headless BLE collector daemon continuously logging readings to JSONL
    #[arg(long)]
    pub daemon: bool,

    /// Force re-querying device firmware, version, and telemetry
    #[arg(long)]
    pub refresh_info: bool,

    /// Show live terminal dashboard (with --daemon/--once runs BLE + dashboard together)
    #[arg(long)]
    pub dashboard: bool,

    /// Render dashboard once from cached state/JSONL and exit
    #[arg(long)]
    pub snapshot: bool,

    /// Connect over BLE, read one snapshot/reading, and exit
    #[arg(long)]
    pub once: bool,

    /// Ignore cached auth key and run full EC-JPAKE handshake
    #[arg(long)]
    pub fresh: bool,

    /// Keep retrying on BLE disconnect even with --once
    #[arg(long)]
    pub retry_on_error: bool,

    /// Scan timeout in seconds per wake-up (default: 360)
    #[arg(long, default_value_t = 360.0)]
    pub timeout: f64,

    /// Display glucose in mg/dL (default)
    #[arg(long, conflicts_with = "mmol")]
    pub mgdl: bool,

    /// Display glucose in mmol/L
    #[arg(long, conflicts_with = "mgdl")]
    pub mmol: bool,

    /// Directory for rolled JSONL logs: glucose.jsonl & boluses.jsonl (default: <data-dir>/logs)
    #[arg(long, env = "SUGAR_LOG_DIR")]
    pub log_dir: Option<PathBuf>,

    /// Roll log files when size reaches this many bytes (default: 10 MiB, 0 to disable)
    #[arg(long, default_value_t = DEFAULT_LOG_MAX_BYTES)]
    pub log_max_bytes: u64,

    /// Number of rotated .N log backups to retain (default: 100, ~1 GiB total)
    #[arg(long, default_value_t = DEFAULT_LOG_BACKUPS)]
    pub log_backups: usize,

    /// Enable debug protocol logging
    #[arg(short, long)]
    pub verbose: bool,
}

impl Cli {
    pub fn is_ble_mode(&self) -> bool {
        if self.command.is_some() || self.watch || self.snapshot {
            return false;
        }
        self.daemon || self.once || self.fresh || self.refresh_info
    }

    pub fn use_mmol(&self) -> bool {
        self.mmol
    }
}

fn is_sugard_daemon_alive(pid: u32) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    let alive = unsafe { libc::kill(pid as libc::pid_t, 0) } == 0;
    if !alive {
        return false;
    }
    if let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) {
        let txt = String::from_utf8_lossy(&cmdline);
        return txt.contains("sugard");
    }
    true
}

fn send_sighup(pid: u32) -> bool {
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGHUP) == 0 }
}

async fn run_pair_pump(
    cli: &Cli,
    state_path: &Path,
    log_path: &Path,
    boluses_path: &Path,
    code: &str,
    wait_timeout_s: u64,
) -> anyhow::Result<i32> {
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        eprintln!("Error: Tandem pump pairing code must be 6 digits (got '{code}').");
        return Ok(2);
    }
    println!("Pairing with Tandem t:slim X2 / Mobi pump (code {code})...");
    println!("Make sure the pump is on: Options -> Device Settings -> Bluetooth Settings -> Pair Device.");

    let conn = Connection::system().await?;
    let agent = BluezPairingAgent::register(conn.clone(), DEFAULT_ADAPTER_PATH).await?;
    let timeout_dur = Duration::from_secs(wait_timeout_s.max(30));

    let result: anyhow::Result<i32> = async {
        let dev = wait_for_tandem_pump(
            &conn,
            DEFAULT_ADAPTER_PATH,
            cli.address.as_deref(),
            cli.name.as_deref(),
            timeout_dur,
        )
        .await?;
        let mut sess = TandemSession::connect(&conn, dev, Duration::from_secs(30)).await?;
        sess.authenticate(Some(code), state_path, true).await?;
        let snap = sess.fetch_full_snapshot(state_path, true).await?;

        let mut readings = load_jsonl_readings(Some(log_path), true, MAX_MEMORY_READINGS);
        let mut boluses = load_boluses(boluses_path, MAX_MEMORY_BOLUSES);
        let mut batch = Vec::new();
        let mut bolus_batch = Vec::new();
        if let Some(ref r) = snap.reading {
            println!("{}", r.format_line(cli.use_mmol()));
            batch.push(r.clone());
        }
        if let Some(ref b) = snap.last_bolus {
            bolus_batch.push(b.clone());
        }
        if cli.backfill.is_enabled() {
            match sess
                .backfill_cgm_history(snap.pump_time_s, snap.pump_time_utc, None, 256)
                .await
            {
                Ok(sync) => {
                    if sync.last_seq.is_some() || sync.sensor_kind.is_some() {
                        let _ = update_state(state_path, |st| {
                            if let Some(ref mut p) = st.pump {
                                if let Some(ls) = sync.last_seq {
                                    p.last_history_seq = Some(ls);
                                }
                                if let Some(fs) = sync.first_seq {
                                    p.earliest_history_seq = Some(match p.earliest_history_seq {
                                        Some(prev) => prev.min(fs),
                                        None => fs,
                                    });
                                }
                                if p.cgm_sensor_type.is_none() {
                                    if let Some(kind) = sync.sensor_kind {
                                        p.cgm_sensor_type = Some(kind.to_string());
                                    }
                                }
                            }
                        });
                    }
                    if !sync.readings.is_empty() {
                        println!(
                            "Backfilled {} CGM readings from pump history.",
                            sync.readings.len()
                        );
                        batch.extend(sync.readings);
                    }
                    if !sync.boluses.is_empty() {
                        println!(
                            "Backfilled {} boluses from pump history.",
                            sync.boluses.len()
                        );
                        bolus_batch.extend(sync.boluses);
                    }
                }
                Err(err) => warn!("Initial pump history backfill skipped: {}", err),
            }
        }
        if !batch.is_empty() {
            readings = merge_and_write_jsonl(
                Some(log_path),
                &readings,
                &batch,
                cli.log_max_bytes,
                cli.log_backups,
            )?;
            let _ = readings.len();
        }
        if !bolus_batch.is_empty() {
            boluses = merge_and_write_boluses(
                Some(boluses_path),
                &boluses,
                &bolus_batch,
                cli.log_max_bytes,
                cli.log_backups,
            )?;
            let _ = boluses.len();
        }

        let st = load_state(state_path);
        if let Some(ref p) = st.pump {
            println!(
                "Paired {} ({}) | API {} | SN {} | IOB: {:.2}u | Insulin: {}u | Bat: {}% | CIQ: {}",
                p.name.as_deref().unwrap_or("Tandem"),
                p.address.as_deref().unwrap_or("?"),
                p.api_version.as_deref().unwrap_or("?"),
                p.serial_num.map(|s| s.to_string()).unwrap_or_else(|| "?".into()),
                p.iob_units.unwrap_or(0.0),
                p.remaining_insulin_units.unwrap_or(0),
                p.battery_pct.unwrap_or(0),
                p.control_iq_mode.as_deref().unwrap_or("?"),
            );
        }
        println!("Run continuous pump daemon with: sugard --daemon");
        sess.disconnect().await;
        Ok(0)
    }
    .await;

    agent.unregister().await;
    result
}

struct PendingHistoryBatch {
    readings: Vec<G7GlucoseReading>,
    boluses: Vec<BolusEvent>,
    chunks: usize,
    earliest_seq: Option<u32>,
    earliest_utc: Option<String>,
    sensor_kind: Option<&'static str>,
}

impl PendingHistoryBatch {
    fn new() -> Self {
        Self {
            readings: Vec::new(),
            boluses: Vec::new(),
            chunks: 0,
            earliest_seq: None,
            earliest_utc: None,
            sensor_kind: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn flush(
        &mut self,
        log_path: &Path,
        boluses_path: &Path,
        state_path: &Path,
        readings: &mut Vec<G7GlucoseReading>,
        boluses: &mut Vec<BolusEvent>,
        log_max_bytes: u64,
        log_backups: usize,
        repack_done: bool,
    ) -> std::io::Result<()> {
        if !self.readings.is_empty() {
            *readings =
                merge_and_write_jsonl(Some(log_path), readings, &self.readings, 0, log_backups)?;
            self.readings.clear();
        }
        if !self.boluses.is_empty() {
            *boluses = merge_and_write_boluses(
                Some(boluses_path),
                boluses,
                &self.boluses,
                0,
                log_backups,
            )?;
            self.boluses.clear();
        }
        if self.earliest_seq.is_some()
            || self.earliest_utc.is_some()
            || self.sensor_kind.is_some()
        {
            let seq_to_save = self.earliest_seq.take();
            let utc_to_save = self.earliest_utc.take();
            let kind_to_save = self.sensor_kind.take();
            let _ = update_state(state_path, |st| {
                if let Some(ref mut p) = st.pump {
                    if let Some(s) = seq_to_save {
                        p.earliest_history_seq = Some(s);
                    }
                    if let Some(u) = utc_to_save {
                        p.earliest_history_utc = Some(u);
                    }
                    if p.cgm_sensor_type.is_none() {
                        if let Some(kind) = kind_to_save {
                            p.cgm_sensor_type = Some(kind.to_string());
                        }
                    }
                }
            });
        }
        self.chunks = 0;
        if repack_done {
            let _ = repack_jsonl_by_size(log_path, log_max_bytes, log_backups);
            let _ = repack_boluses_by_size(boluses_path, log_max_bytes, log_backups);
        }
        Ok(())
    }
}

async fn run_tandem_collector(
    cli: &Cli,
    state_path: &Path,
    log_path: &Path,
    boluses_path: &Path,
) -> anyhow::Result<i32> {
    let mut readings = load_jsonl_readings(Some(log_path), true, MAX_MEMORY_READINGS);
    let mut boluses = load_boluses(boluses_path, MAX_MEMORY_BOLUSES);
    let conn = Connection::system().await?;
    let agent = BluezPairingAgent::register(conn.clone(), DEFAULT_ADAPTER_PATH).await?;

    let my_pid = std::process::id();
    let _ = update_state(state_path, |st| {
        st.active_source = Some("tandem".into());
        if cli.daemon {
            st.daemon_pid = Some(my_pid);
        }
    });

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut force_fresh = cli.fresh;
    let timeout_dur = Duration::from_secs_f64(cli.timeout.max(30.0));

    let exit_code = 'outer: loop {
        let st_now = load_state(state_path);
        let saved_addr = cli
            .address
            .clone()
            .or_else(|| st_now.pump.as_ref().and_then(|p| p.address.clone()));
        let saved_name = cli
            .name
            .clone()
            .or_else(|| st_now.pump.as_ref().and_then(|p| p.name.clone()));

        let dev = tokio::select! {
            r = wait_for_tandem_pump(&conn, DEFAULT_ADAPTER_PATH, saved_addr.as_deref(), saved_name.as_deref(), timeout_dur) => match r {
                Ok(d) => d,
                Err(err) => {
                    warn!("Tandem scan ended: {}", err);
                    if cli.once && !cli.retry_on_error {
                        break 'outer 1;
                    }
                    sleep(Duration::from_secs(5)).await;
                    continue 'outer;
                }
            },
            _ = sigint.recv() => {
                stop_discovery(&conn, DEFAULT_ADAPTER_PATH).await;
                break 'outer 0;
            }
            _ = sigterm.recv() => {
                stop_discovery(&conn, DEFAULT_ADAPTER_PATH).await;
                break 'outer 0;
            }
        };

        let mut sess = match TandemSession::connect(&conn, dev, Duration::from_secs(30)).await {
            Ok(s) => s,
            Err(err) => {
                warn!("Tandem connect failed: {}", err);
                if cli.once && !cli.retry_on_error {
                    break 'outer 1;
                }
                sleep(Duration::from_secs(5)).await;
                continue 'outer;
            }
        };

        if let Err(err) = sess
            .authenticate(cli.code.as_deref(), state_path, force_fresh)
            .await
        {
            error!("Tandem auth failed: {}", err);
            sess.disconnect().await;
            if cli.once {
                break 'outer 1;
            }
            sleep(Duration::from_secs(10)).await;
            continue 'outer;
        }
        force_fresh = false;

        let need_ver = cli.refresh_info
            || load_state(state_path)
                .pump
                .as_ref()
                .and_then(|p| p.serial_num)
                .is_none();

        let (mut pump_time_s, mut pump_time_utc, hist_first_seq, mut hist_earliest_seq, mut pending_gaps, mut reached_backfill_target) =
            match sess.fetch_full_snapshot(state_path, need_ver).await {
                Ok(snap) => {
                    let mut batch = Vec::new();
                    let mut bolus_batch = Vec::new();
                    if let Some(ref b) = snap.last_bolus {
                        bolus_batch.push(b.clone());
                    }

                    let mut h_first_seq: Option<u32> = None;
                    let cached_pump = load_state(state_path).pump;
                    let mut h_earliest_seq: Option<u32> =
                        cached_pump.as_ref().and_then(|p| p.earliest_history_seq);
                    let mut h_earliest_utc: Option<String> =
                        cached_pump.as_ref().and_then(|p| p.earliest_history_utc.clone());
                    let mut h_pending_gaps: Vec<(u32, u32)> = cached_pump
                        .as_ref()
                        .map(|p| p.pending_history_gaps.clone())
                        .unwrap_or_default();

                    if cli.backfill.is_enabled() {
                        if let Ok(h_status) = sess.query_history_log_status().await {
                            if h_status.num_entries > 0 && h_status.last_seq >= h_status.first_seq {
                                h_first_seq = Some(h_status.first_seq);
                                let before_len = h_pending_gaps.len();
                                h_pending_gaps = h_pending_gaps
                                    .into_iter()
                                    .filter_map(|(lo, hi)| {
                                        if hi < h_status.first_seq {
                                            None
                                        } else {
                                            Some((lo.max(h_status.first_seq), hi))
                                        }
                                    })
                                    .collect();
                                if h_pending_gaps.len() != before_len {
                                    let pruned = h_pending_gaps.clone();
                                    let _ = update_state(state_path, |st| {
                                        if let Some(ref mut p) = st.pump {
                                            p.pending_history_gaps = pruned;
                                        }
                                    });
                                }
                                info!(
                                    "Pump HistoryLog holds {} entries (seq {}..={}; backfill={})",
                                    h_status.num_entries,
                                    h_status.first_seq,
                                    h_status.last_seq,
                                    cli.backfill
                                );
                            }
                        }
                        let prev_seq = load_state(state_path)
                            .pump
                            .as_ref()
                            .and_then(|p| p.last_history_seq);
                        // Fast forward catch-up from prev_seq..=last_seq (or last 512 entries on first connect)
                        match sess
                            .backfill_cgm_history(
                                snap.pump_time_s,
                                snap.pump_time_utc,
                                prev_seq,
                                4096,
                            )
                            .await
                        {
                            Ok(sync) => {
                                if sync.last_seq.is_some()
                                    || sync.first_seq.is_some()
                                    || sync.sensor_kind.is_some()
                                {
                                    let sync_min_utc = sync.min_pump_ts.map(|ts| {
                                        let age = snap.pump_time_s.saturating_sub(ts) as i64;
                                        fmt_utc(snap.pump_time_utc - chrono::Duration::seconds(age))
                                    });
                                    let mut added_gaps = Vec::new();
                                    let _ = update_state(state_path, |st| {
                                        if let Some(ref mut p) = st.pump {
                                            added_gaps = record_forward_sync_gaps(p, &sync);
                                            h_pending_gaps = p.pending_history_gaps.clone();
                                            if let Some(fs) = sync.first_seq {
                                                let updated_earliest =
                                                    match p.earliest_history_seq {
                                                        Some(prev) => prev.min(fs),
                                                        None => fs,
                                                    };
                                                if p.earliest_history_seq.map_or(true, |prev| fs < prev) {
                                                    if let Some(ref u) = sync_min_utc {
                                                        p.earliest_history_utc = Some(u.clone());
                                                        h_earliest_utc = Some(u.clone());
                                                    }
                                                }
                                                p.earliest_history_seq = Some(updated_earliest);
                                                h_earliest_seq = Some(updated_earliest);
                                            }
                                            if p.cgm_sensor_type.is_none() {
                                                if let Some(kind) = sync.sensor_kind {
                                                    p.cgm_sensor_type = Some(kind.to_string());
                                                }
                                            }
                                        }
                                    });
                                    if !added_gaps.is_empty() {
                                        warn!(
                                            "Queued {} interrupted Tandem HistoryLog gap(s) for retry: {:?}",
                                            added_gaps.len(),
                                            added_gaps
                                        );
                                    }
                                }
                                batch.extend(sync.readings);
                                bolus_batch.extend(sync.boluses);
                            }
                            Err(err) => warn!("Tandem history backfill note: {}", err),
                        }
                        // If we didn't have an earliest cursor yet (e.g. prev_seq == last_seq), start walking back from prev_seq
                        if h_earliest_seq.is_none() {
                            h_earliest_seq = load_state(state_path)
                                .pump
                                .as_ref()
                                .and_then(|p| p.last_history_seq);
                        }
                    }

                    let already_at_target = match cli.backfill.tandem_limit_minutes() {
                        Some(0) => true,
                        Some(mins) => h_earliest_utc
                            .as_deref()
                            .and_then(parse_utc)
                            .map(|dt| {
                                dt <= snap.pump_time_utc - chrono::Duration::minutes(mins as i64)
                            })
                            .unwrap_or(false),
                        None => false,
                    };

                    // Only allow rollover/repack once we KNOW backfill is disabled, reached its
                    // lookback target, or walked all the way down to `h_first_seq`. If a transient
                    // BLE disconnect prevented reading `h_first_seq`, defer rollover so we never
                    // prematurely split the active log mid-backfill.
                    let backfill_done = match (h_first_seq, h_earliest_seq) {
                        (Some(f), Some(e)) => e <= f,
                        _ => false,
                    };
                    let defer_rollover = cli.backfill.is_enabled()
                        && (!h_pending_gaps.is_empty() || (!already_at_target && !backfill_done));

                    if let Some(ref r) = snap.reading {
                        batch.push(r.clone());
                    }
                    if !batch.is_empty() {
                        readings = merge_and_write_jsonl(
                            Some(log_path),
                            &readings,
                            &batch,
                            0,
                            cli.log_backups,
                        )?;
                        if let Some(ref r) = snap.reading {
                            println!("{}", r.format_line(cli.use_mmol()));
                        }
                    }
                    if !bolus_batch.is_empty() {
                        boluses = merge_and_write_boluses(
                            Some(boluses_path),
                            &boluses,
                            &bolus_batch,
                            0,
                            cli.log_backups,
                        )?;
                    }
                    if !defer_rollover {
                        let _ = repack_jsonl_by_size(log_path, cli.log_max_bytes, cli.log_backups);
                        let _ = repack_boluses_by_size(
                            boluses_path,
                            cli.log_max_bytes,
                            cli.log_backups,
                        );
                    }
                    if let Some(ref p) = load_state(state_path).pump {
                        info!(
                            "Pump: {} | IOB {:.2}u | Insulin {}u | Bat {}% | CIQ {}",
                            p.name.as_deref().unwrap_or("Tandem"),
                            p.iob_units.unwrap_or(0.0),
                            p.remaining_insulin_units.unwrap_or(0),
                            p.battery_pct.unwrap_or(0),
                            p.control_iq_mode.as_deref().unwrap_or("?"),
                        );
                    }
                    if cli.once {
                        sess.disconnect().await;
                        break 'outer 0;
                    }
                    (
                        snap.pump_time_s,
                        snap.pump_time_utc,
                        h_first_seq,
                        h_earliest_seq,
                        h_pending_gaps,
                        already_at_target,
                    )
                }
                Err(err) => {
                    warn!("Initial Tandem snapshot failed: {}", err);
                    sess.disconnect().await;
                    if cli.once && !cli.retry_on_error {
                        break 'outer 1;
                    }
                    sleep(Duration::from_secs(5)).await;
                    continue 'outer;
                }
            };

        // Stay connected: prioritize live QUALIFYING_EVENTS, 60s safety refresh, 5m forward
        // HistoryLog catch-up (picks up sensor->pump backfills while connected), and background
        // backward HistoryLog backfill all the way to the pump's oldest stored entry!
        info!("Listening for live Tandem QualifyingEvents...");
        let mut disc_rx = sess.disc_rx.clone();
        let mut last_periodic = Instant::now();
        let mut last_forward_sync = Instant::now();
        let mut deep_backfill_cgm = 0usize;
        let mut deep_backfill_boluses = 0usize;
        let mut gap_empty_retries = 0u32;
        let mut pending = PendingHistoryBatch::new();

        loop {
            if *disc_rx.borrow() {
                pending.flush(
                    log_path,
                    boluses_path,
                    state_path,
                    &mut readings,
                    &mut boluses,
                    cli.log_max_bytes,
                    cli.log_backups,
                    false,
                )?;
                warn!("Tandem pump disconnected; reconnecting in 5s...");
                break;
            }
            let need_gap_fill = cli.backfill.is_enabled() && !pending_gaps.is_empty() && gap_empty_retries < 3;
            let need_deep_backfill = cli.backfill.is_enabled()
                && !reached_backfill_target
                && matches!((hist_first_seq, hist_earliest_seq), (Some(f), Some(e)) if e > f);
            let backfill_known_done = match (hist_first_seq, hist_earliest_seq) {
                (Some(f), Some(e)) => e <= f,
                _ => false,
            };
            let live_max_bytes = if cli.backfill.is_enabled()
                && ((need_gap_fill) || (!reached_backfill_target && !backfill_known_done))
            {
                0
            } else {
                cli.log_max_bytes
            };
            let next_periodic_wait = Duration::from_secs(60)
                .saturating_sub(last_periodic.elapsed());
            let tick_wait = if need_gap_fill || need_deep_backfill {
                next_periodic_wait.min(Duration::from_millis(250))
            } else {
                next_periodic_wait.max(Duration::from_secs(1))
            };

            tokio::select! {
                biased;
                _ = sigint.recv() => {
                    pending.flush(
                        log_path,
                        boluses_path,
                        state_path,
                        &mut readings,
                        &mut boluses,
                        cli.log_max_bytes,
                        cli.log_backups,
                        false,
                    )?;
                    sess.disconnect().await;
                    break 'outer 0;
                }
                _ = sigterm.recv() => {
                    pending.flush(
                        log_path,
                        boluses_path,
                        state_path,
                        &mut readings,
                        &mut boluses,
                        cli.log_max_bytes,
                        cli.log_backups,
                        false,
                    )?;
                    sess.disconnect().await;
                    break 'outer 0;
                }
                _ = disc_rx.changed() => {
                    if *disc_rx.borrow() {
                        pending.flush(
                            log_path,
                            boluses_path,
                            state_path,
                            &mut readings,
                            &mut boluses,
                            cli.log_max_bytes,
                            cli.log_backups,
                            false,
                        )?;
                        warn!("Tandem pump disconnected; reconnecting in 5s...");
                        break;
                    }
                }
                maybe_qe = sess.qe_rx.recv() => {
                    let Some(raw_qe) = maybe_qe else {
                        pending.flush(
                            log_path,
                            boluses_path,
                            state_path,
                            &mut readings,
                            &mut boluses,
                            cli.log_max_bytes,
                            cli.log_backups,
                            false,
                        )?;
                        break;
                    };
                    match sess.handle_qualifying_event(&raw_qe, state_path).await {
                        Ok((reading_opt, bolus_opt)) => {
                            if let Some(r) = reading_opt {
                                readings = merge_and_write_jsonl(
                                    Some(log_path),
                                    &readings,
                                    std::slice::from_ref(&r),
                                    live_max_bytes,
                                    cli.log_backups,
                                )?;
                                println!("{}", r.format_line(cli.use_mmol()));
                            }
                            if let Some(b) = bolus_opt {
                                boluses = merge_and_write_boluses(
                                    Some(boluses_path),
                                    &boluses,
                                    std::slice::from_ref(&b),
                                    live_max_bytes,
                                    cli.log_backups,
                                )?;
                            }
                        }
                        Err(err) => {
                            pending.flush(
                                log_path,
                                boluses_path,
                                state_path,
                                &mut readings,
                                &mut boluses,
                                cli.log_max_bytes,
                                cli.log_backups,
                                false,
                            )?;
                            warn!("Error handling Tandem QualifyingEvent: {}", err);
                            break;
                        }
                    }
                }
                _ = sleep(tick_wait) => {
                    if last_periodic.elapsed() >= Duration::from_secs(60) {
                        last_periodic = Instant::now();
                        match sess.fetch_full_snapshot(state_path, false).await {
                            Ok(snap) => {
                                pump_time_s = snap.pump_time_s;
                                pump_time_utc = snap.pump_time_utc;
                                if let Some(r) = snap.reading {
                                    readings = merge_and_write_jsonl(
                                        Some(log_path),
                                        &readings,
                                        std::slice::from_ref(&r),
                                        live_max_bytes,
                                        cli.log_backups,
                                    )?;
                                }
                                if let Some(b) = snap.last_bolus {
                                    boluses = merge_and_write_boluses(
                                        Some(boluses_path),
                                        &boluses,
                                        std::slice::from_ref(&b),
                                        live_max_bytes,
                                        cli.log_backups,
                                    )?;
                                }
                                // Every 5 minutes while connected, pull any newly added forward HistoryLog entries
                                // so sensor->pump backfills (after brief CGM signal loss) are captured automatically.
                                if cli.backfill.is_enabled() && last_forward_sync.elapsed() >= Duration::from_secs(300) {
                                    last_forward_sync = Instant::now();
                                    let prev_seq = load_state(state_path)
                                        .pump
                                        .as_ref()
                                        .and_then(|p| p.last_history_seq);
                                    if let Ok(sync) = sess
                                        .backfill_cgm_history(pump_time_s, pump_time_utc, prev_seq, 256)
                                        .await
                                    {
                                        if sync.last_seq.is_some() {
                                            let mut added_gaps = Vec::new();
                                            let _ = update_state(state_path, |st| {
                                                if let Some(ref mut p) = st.pump {
                                                    added_gaps = record_forward_sync_gaps(p, &sync);
                                                    pending_gaps = p.pending_history_gaps.clone();
                                                }
                                            });
                                            if !added_gaps.is_empty() {
                                                warn!(
                                                    "Queued {} interrupted Tandem HistoryLog gap(s) for retry: {:?}",
                                                    added_gaps.len(),
                                                    added_gaps
                                                );
                                            }
                                        }
                                        if !sync.readings.is_empty() {
                                            readings = merge_and_write_jsonl(
                                                Some(log_path),
                                                &readings,
                                                &sync.readings,
                                                live_max_bytes,
                                                cli.log_backups,
                                            )?;
                                        }
                                        if !sync.boluses.is_empty() {
                                            boluses = merge_and_write_boluses(
                                                Some(boluses_path),
                                                &boluses,
                                                &sync.boluses,
                                                live_max_bytes,
                                                cli.log_backups,
                                            )?;
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                pending.flush(
                                    log_path,
                                    boluses_path,
                                    state_path,
                                    &mut readings,
                                    &mut boluses,
                                    cli.log_max_bytes,
                                    cli.log_backups,
                                    false,
                                )?;
                                warn!("Periodic Tandem poll failed ({}); reconnecting...", err);
                                break;
                            }
                        }
                    } else if need_gap_fill {
                        // Drain newest pending gap first so recent holes on the trend graph fill immediately.
                        let (gap_lo, gap_hi) = *pending_gaps.last().unwrap();
                        let chunk_count = ((gap_hi - gap_lo + 1).min(128)) as u8;
                        let expected_lo = gap_hi.saturating_sub(chunk_count as u32 - 1);
                        match sess
                            .fetch_history_log_chunk(pump_time_s, pump_time_utc, gap_hi, chunk_count)
                            .await
                        {
                            Ok(part) => {
                                if part.fetched_count == 0 {
                                    gap_empty_retries += 1;
                                    warn!(
                                        "Empty HistoryLog gap chunk seq {}..={} (attempt {}/3)",
                                        expected_lo, gap_hi, gap_empty_retries
                                    );
                                    continue;
                                }
                                gap_empty_retries = 0;
                                let got_lo = part.first_seq.unwrap_or(expected_lo);
                                let got_hi = part.last_seq.unwrap_or(gap_hi);
                                if !part.readings.is_empty() {
                                    readings = merge_and_write_jsonl(
                                        Some(log_path),
                                        &readings,
                                        &part.readings,
                                        live_max_bytes,
                                        cli.log_backups,
                                    )?;
                                }
                                if !part.boluses.is_empty() {
                                    boluses = merge_and_write_boluses(
                                        Some(boluses_path),
                                        &boluses,
                                        &part.boluses,
                                        live_max_bytes,
                                        cli.log_backups,
                                    )?;
                                }
                                let got_cgm = part.readings.len();
                                let got_bol = part.boluses.len();
                                let _ = update_state(state_path, |st| {
                                    if let Some(ref mut p) = st.pump {
                                        resolve_history_gap(&mut p.pending_history_gaps, got_lo, got_hi);
                                        pending_gaps = p.pending_history_gaps.clone();
                                    }
                                });
                                info!(
                                    "Filled Tandem HistoryLog gap seq {}..={}: {} CGM + {} bolus records ({} gap(s) left)",
                                    got_lo,
                                    got_hi,
                                    got_cgm,
                                    got_bol,
                                    pending_gaps.len()
                                );
                                if pending_gaps.is_empty() && (reached_backfill_target || backfill_known_done) {
                                    let _ = repack_jsonl_by_size(log_path, cli.log_max_bytes, cli.log_backups);
                                    let _ = repack_boluses_by_size(boluses_path, cli.log_max_bytes, cli.log_backups);
                                }
                            }
                            Err(err) => {
                                warn!("Tandem HistoryLog gap fill paused at seq {}..={}: {}; reconnecting...", expected_lo, gap_hi, err);
                                break;
                            }
                        }
                    } else if need_deep_backfill {
                        let first = hist_first_seq.unwrap();
                        let earliest = hist_earliest_seq.unwrap();
                        // Tandem HistoryLogRequest streams descending from newest_seq down to newest_seq - count + 1
                        let chunk_hi = earliest.saturating_sub(1);
                        let chunk_count = ((chunk_hi - first + 1).min(128)) as u8;
                        let expected_lo = chunk_hi.saturating_sub(chunk_count as u32 - 1);
                        match sess
                            .fetch_history_log_chunk(pump_time_s, pump_time_utc, chunk_hi, chunk_count)
                            .await
                        {
                            Ok(part) => {
                                if part.fetched_count == 0 {
                                    warn!("Empty HistoryLog chunk at seq {}; pausing backfill briefly", chunk_hi);
                                    continue;
                                }
                                let new_earliest = part.first_seq.unwrap_or(expected_lo);
                                deep_backfill_cgm += part.readings.len();
                                deep_backfill_boluses += part.boluses.len();
                                pending.readings.extend(part.readings);
                                pending.boluses.extend(part.boluses);
                                if part.sensor_kind.is_some() {
                                    pending.sensor_kind = part.sensor_kind;
                                }
                                if let Some(min_ts) = part.min_pump_ts {
                                    let age = pump_time_s.saturating_sub(min_ts) as i64;
                                    pending.earliest_utc = Some(fmt_utc(
                                        pump_time_utc - chrono::Duration::seconds(age),
                                    ));
                                }
                                hist_earliest_seq = Some(new_earliest);
                                pending.earliest_seq = Some(new_earliest);
                                pending.chunks += 1;

                                let remaining = new_earliest.saturating_sub(first);
                                let reached_cutoff = match cli.backfill.tandem_limit_minutes() {
                                    None => false,
                                    Some(0) => true,
                                    Some(mins) => {
                                        let cutoff =
                                            pump_time_s.saturating_sub(mins.saturating_mul(60));
                                        part.min_pump_ts.map(|ts| ts <= cutoff).unwrap_or(false)
                                    }
                                };
                                if remaining == 0 || reached_cutoff {
                                    reached_backfill_target = true;
                                    pending.flush(
                                        log_path,
                                        boluses_path,
                                        state_path,
                                        &mut readings,
                                        &mut boluses,
                                        cli.log_max_bytes,
                                        cli.log_backups,
                                        true,
                                    )?;
                                    if remaining == 0 {
                                        info!(
                                            "Tandem full HistoryLog backfill complete! Reached oldest pump entry seq {} (+{} CGM, +{} boluses this session)",
                                            first, deep_backfill_cgm, deep_backfill_boluses
                                        );
                                    } else {
                                        info!(
                                            "Tandem HistoryLog backfill reached --backfill {} window at seq {} (+{} CGM, +{} boluses this session)",
                                            cli.backfill, new_earliest, deep_backfill_cgm, deep_backfill_boluses
                                        );
                                    }
                                } else {
                                    if pending.chunks >= 10 {
                                        pending.flush(
                                            log_path,
                                            boluses_path,
                                            state_path,
                                            &mut readings,
                                            &mut boluses,
                                            cli.log_max_bytes,
                                            cli.log_backups,
                                            false,
                                        )?;
                                    }
                                    if (earliest / 1000) != (new_earliest / 1000) {
                                        info!(
                                            "Backfilling Tandem history: seq {}..={} remaining ({} CGM + {} boluses extracted so far)",
                                            first, new_earliest, deep_backfill_cgm, deep_backfill_boluses
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                pending.flush(
                                    log_path,
                                    boluses_path,
                                    state_path,
                                    &mut readings,
                                    &mut boluses,
                                    cli.log_max_bytes,
                                    cli.log_backups,
                                    false,
                                )?;
                                warn!("Background Tandem history backfill paused ({}); reconnecting...", err);
                                break;
                            }
                        }
                    }
                }
            }
        }

        sess.disconnect().await;
        tokio::select! {
            _ = sleep(Duration::from_secs(5)) => {}
            _ = sigint.recv() => break 'outer 0,
            _ = sigterm.recv() => break 'outer 0,
        }
    };

    if cli.daemon {
        let _ = update_state(state_path, |st| {
            if st.daemon_pid == Some(my_pid) {
                st.daemon_pid = None;
            }
        });
    }
    agent.unregister().await;
    Ok(exit_code)
}

async fn run_pair_command(
    cli: &Cli,
    state_path: &Path,
    certs_path: &Path,
    log_path: &Path,
    boluses_path: &Path,
    code_opt: Option<String>,
    pump: bool,
    cancel: bool,
    include_current: bool,
    wait_timeout_s: u64,
) -> anyhow::Result<i32> {
    if !cancel {
        if let Some(ref raw) = code_opt {
            let trimmed = raw.trim();
            if pump || (trimmed.len() == 6 && trimmed.chars().all(|c| c.is_ascii_digit())) {
                return run_pair_pump(
                    cli,
                    state_path,
                    log_path,
                    boluses_path,
                    trimmed,
                    wait_timeout_s,
                )
                .await;
            }
        } else if pump {
            eprintln!("Error: provide the 6-digit pairing code shown on your Tandem pump (e.g. `sugard pair --pump 123456`).");
            return Ok(2);
        }
    }
    let state = load_state(state_path);
    let live_pid = state.daemon_pid.filter(|&p| is_sugard_daemon_alive(p));

    if cancel {
        let mut had_active = false;
        let _ = update_state(state_path, |st| {
            if let Some(ref mut req) = st.pair_request {
                if req.is_active() {
                    req.status = "cancelled".into();
                    req.message = Some("Cancelled by user".into());
                    req.updated_utc = Some(fmt_utc(Utc::now()));
                    had_active = true;
                }
            }
        })?;
        if let Some(pid) = live_pid {
            let _ = send_sighup(pid);
        }
        if had_active {
            println!("Cancelled active pairing request.");
        } else {
            println!("No active pairing request to cancel.");
        }
        return Ok(0);
    }

    let Some(raw_code) = code_opt else {
        eprintln!("Error: provide the 4-digit pairing code (e.g. `sugard pair 1234`) or pass `--cancel`.");
        return Ok(2);
    };
    let code = raw_code.trim().to_string();
    if code.len() != 4 || !code.chars().all(|c| c.is_ascii_digit()) {
        eprintln!("Error: Dexcom G7 pairing code must be 4 digits (got '{code}').");
        return Ok(2);
    }

    let (_, _, current_addr) = resolve_saved_sensor(&state, None, None, None);
    let mut exclude_addrs = Vec::new();
    if !include_current {
        if let Some(ref addr) = current_addr {
            exclude_addrs.push(addr.to_uppercase());
        }
    }

    // Option A: If the background daemon is running, hand off live via g7_state.json + SIGHUP
    if let Some(pid) = live_pid {
        let now_str = fmt_utc(Utc::now());
        let req = PairRequest {
            code: code.clone(),
            requested_utc: now_str.clone(),
            exclude_addrs: exclude_addrs.clone(),
            status: "pending".into(),
            message: Some(format!("Signaling running sugard daemon (pid {pid})...")),
            paired_address: None,
            paired_name: None,
            updated_utc: Some(now_str),
        };
        update_state(state_path, |st| {
            st.pair_request = Some(req.clone());
        })?;

        if !send_sighup(pid) {
            eprintln!("Warning: could not send SIGHUP to daemon pid {pid}; waiting for daemon poll...");
        } else {
            println!(
                "Signaled running sugard daemon (pid {pid}) to pair new sensor with code {code}."
            );
        }
        if !exclude_addrs.is_empty() {
            println!(
                "Excluding previous sensor {} during discovery (use --include-current to override).",
                exclude_addrs.join(", ")
            );
        }
        println!("Waiting for new sensor wake-up (Dexcom G7 advertises once every 5 minutes)...");

        let mut sigint = signal(SignalKind::interrupt())?;
        let mut sigterm = signal(SignalKind::terminate())?;
        let deadline = Instant::now() + Duration::from_secs(wait_timeout_s.max(30));
        let mut last_printed = String::new();

        loop {
            let st = load_state(state_path);
            if let Some(ref pr) = st.pair_request {
                if pr.requested_utc == req.requested_utc {
                    let msg = pr
                        .message
                        .as_deref()
                        .unwrap_or(pr.status.as_str())
                        .to_string();
                    if msg != last_printed && pr.status != "pending" {
                        println!("[{}] {}", pr.status, msg);
                        last_printed = msg;
                    }
                    match pr.status.as_str() {
                        "bonded" => {
                            let label = pr
                                .paired_name
                                .as_deref()
                                .or(pr.paired_address.as_deref())
                                .unwrap_or("new sensor");
                            println!("Done! Daemon is now tracking {label}.");
                            return Ok(0);
                        }
                        "failed" => {
                            eprintln!("Pairing failed.");
                            return Ok(1);
                        }
                        "cancelled" => {
                            println!("Pairing request was cancelled.");
                            return Ok(1);
                        }
                        _ => {}
                    }
                }
            }

            if Instant::now() >= deadline {
                println!(
                    "Still waiting after {wait_timeout_s}s — sugard daemon will continue scanning in the background."
                );
                println!("Check progress with `journalctl --user -u sugard -f` or cancel with `sugard pair --cancel`.");
                return Ok(0);
            }

            tokio::select! {
                _ = sleep(Duration::from_millis(500)) => {}
                _ = sigint.recv() => {
                    println!("\nStopped watching. The sugard daemon is still scanning in the background.");
                    println!("Run `sugard pair --cancel` to cancel and return to the previous sensor.");
                    return Ok(0);
                }
                _ = sigterm.recv() => return Ok(0),
            }
        }
    }

    // Fallback when no daemon is running: pair directly in this process
    println!("No running sugard daemon detected — pairing directly for code {code}...");
    if !exclude_addrs.is_empty() {
        println!(
            "Excluding previous sensor {} during discovery (use --include-current to override).",
            exclude_addrs.join(", ")
        );
    }

    let certs = KeksCertBundle::from_json_file(certs_path)?;
    let conn = Connection::system().await?;
    let agent = BluezPairingAgent::register(conn.clone(), DEFAULT_ADAPTER_PATH).await?;
    let mut rejected: HashSet<String> = exclude_addrs.into_iter().collect();
    let readings = load_jsonl_readings(Some(log_path), true, MAX_MEMORY_READINGS);
    let empty_gaps: HashSet<(u32, u32)> = HashSet::new();
    let deadline = Instant::now() + Duration::from_secs(wait_timeout_s.max(30));

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    let exit_code = 'pair_loop: loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            eprintln!("Timed out waiting for a Dexcom G7 matching code {code}.");
            break 1;
        };
        let scan_res = tokio::select! {
            r = wait_for_sensor(&conn, DEFAULT_ADAPTER_PATH, None, None, rem, &rejected) => r,
            _ = sigint.recv() => {
                stop_discovery(&conn, DEFAULT_ADAPTER_PATH).await;
                break 'pair_loop 130;
            }
            _ = sigterm.recv() => {
                stop_discovery(&conn, DEFAULT_ADAPTER_PATH).await;
                break 'pair_loop 143;
            }
        };
        let dev = match scan_res {
            Ok(d) => d,
            Err(err) => {
                eprintln!("Scan error: {err}");
                break 1;
            }
        };
        let dev_addr = dev.address.to_uppercase();
        let dev_label = dev.name.as_deref().unwrap_or(&dev_addr);
        println!("Found {dev_label} ({dev_addr}); authenticating...");

        let opts = ReadSessionOptions {
            code: &code,
            certs: &certs,
            state_path,
            force_fresh: true,
            backfill_minutes: 0,
            logged_readings: &readings,
            skip_backfill_gaps: &empty_gaps,
            query_health: true,
            refresh_version: true,
            connect_timeout: Duration::from_secs(30),
        };
        let step = tokio::select! {
            r = read_once_from_device(&conn, &dev, &opts) => r,
            _ = sigint.recv() => {
                disconnect_bluez_device(&conn, &dev.object_path).await;
                break 'pair_loop 130;
            }
            _ = sigterm.recv() => {
                disconnect_bluez_device(&conn, &dev.object_path).await;
                break 'pair_loop 143;
            }
        };

        match step {
            Ok(res) if res.wrong_code_device => {
                println!("Skipped {dev_label} ({dev_addr}) — pairing code did not match; continuing scan...");
                rejected.insert(dev_addr);
                sleep(Duration::from_secs(1)).await;
                continue;
            }
            Ok(res) if res.just_bonded || res.reading.is_some() => {
                if let Some(ref reading) = res.reading {
                    let _ = merge_and_write_jsonl(
                        Some(log_path),
                        &readings,
                        std::slice::from_ref(reading),
                        cli.log_max_bytes,
                        cli.log_backups,
                    )?;
                    println!("{}", reading.format_line(cli.use_mmol()));
                }
                let _ = update_state(state_path, |st| {
                    st.active_source = Some("g7".into());
                    st.active_sensor = Some(dev_addr.clone());
                    st.pair_request = None;
                });
                if let Some(ref old_mac) = current_addr {
                    if !old_mac.eq_ignore_ascii_case(&dev_addr) {
                        match remove_bluez_device(&conn, DEFAULT_ADAPTER_PATH, old_mac).await {
                            Ok(true) => println!("Removed old sensor {old_mac} from BlueZ."),
                            Ok(false) => {}
                            Err(err) => warn!("Could not remove old sensor {old_mac}: {err}"),
                        }
                    }
                }
                println!("Paired {dev_label} ({dev_addr})!");
                println!("Start the background daemon with: systemctl --user start sugard.service");
                break 0;
            }
            Ok(_) => {
                println!("Wake-up ended before bonding completed; waiting for next wake-up...");
                sleep(Duration::from_secs(2)).await;
            }
            Err(err) => {
                println!("Attempt ended ({err}); waiting for next wake-up...");
                sleep(Duration::from_secs(2)).await;
            }
        }
    };

    agent.unregister().await;
    Ok(exit_code)
}

struct AltScreenGuard {
    active: bool,
}

impl AltScreenGuard {
    fn enter(enable: bool) -> Self {
        if enable {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(ENTER_ALT_SCREEN.as_bytes());
            let _ = out.flush();
        }
        Self { active: enable }
    }
}

impl Drop for AltScreenGuard {
    fn drop(&mut self) {
        if self.active {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(EXIT_ALT_SCREEN.as_bytes());
            let _ = out.flush();
        }
    }
}

async fn run_watch_dashboard(
    cli: &Cli,
    state_path: &Path,
    log_path: &Path,
    boluses_path: &Path,
) -> anyhow::Result<i32> {
    let is_tty = is_stdout_tty();
    let _alt = AltScreenGuard::enter(is_tty);

    let mut winch = signal(SignalKind::window_change())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    let mut last_frame = String::new();
    let mut last_log_sig = None;
    let mut last_state_sig = None;
    let mut last_bolus_sig = None;
    let mut readings: Vec<G7GlucoseReading> = Vec::new();
    let mut boluses: Vec<BolusEvent> = Vec::new();
    let mut state = sugard::storage::G7State::default();
    let mut force_redraw = false;

    loop {
        let cur_log_sig = file_sig(log_path);
        if cur_log_sig != last_log_sig {
            readings = load_jsonl_readings(Some(log_path), true, MAX_MEMORY_READINGS);
            last_log_sig = cur_log_sig;
        }

        let cur_state_sig = file_sig(state_path);
        if cur_state_sig != last_state_sig {
            state = load_state(state_path);
            last_state_sig = cur_state_sig;
        }

        let cur_bolus_sig = file_sig(boluses_path);
        if cur_bolus_sig != last_bolus_sig {
            boluses = load_boluses(boluses_path, MAX_MEMORY_BOLUSES);
            last_bolus_sig = cur_bolus_sig;
        }

        let (code, target_name, target_addr) = resolve_saved_sensor(
            &state,
            cli.code.as_deref(),
            cli.name.as_deref(),
            cli.address.as_deref(),
        );
        let sensor = target_addr
            .as_deref()
            .and_then(|a| state.sensors.get(a).cloned());
        let meta = DashboardMeta::from_state(sensor, target_name, target_addr, code)
            .with_pair_request(state.pair_request.clone())
            .with_pump(state.pump.clone())
            .with_active_source(state.active_source.clone());

        let (_, term_r) = terminal_size();
        let frame = render_dashboard(
            &readings,
            &meta,
            &DashboardOptions {
                status_line: None,
                now: None,
                use_color: is_tty,
                use_mmol: cli.use_mmol(),
                cols: None,
                rows: Some(term_r),
                boluses: &boluses,
            },
        );
        if frame != last_frame || force_redraw {
            force_redraw = false;
            last_frame = frame.clone();
            let mut out = std::io::stdout().lock();
            if is_tty {
                out.write_all(format_live_frame_sized(&frame, Some(term_r)).as_bytes())?;
            } else {
                writeln!(out, "{frame}")?;
            }
            out.flush()?;
        }

        tokio::select! {
            _ = sleep(Duration::from_secs(1)) => {}
            _ = winch.recv() => { force_redraw = true; }
            _ = sigint.recv() => { return Ok(0); }
            _ = sigterm.recv() => { return Ok(0); }
        }
    }
}

#[derive(Default)]
struct SharedDashState {
    readings: Vec<G7GlucoseReading>,
    target_addr: Option<String>,
    target_name: Option<String>,
    code: String,
    status_text: String,
    sleep_until: Option<Instant>,
    sleep_prefix: String,
    last_frame: String,
}

impl SharedDashState {
    fn current_status(&self) -> String {
        if let Some(until) = self.sleep_until {
            let rem = until
                .checked_duration_since(Instant::now())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let prefix = if self.sleep_prefix.is_empty() {
                "Reading OK"
            } else {
                &self.sleep_prefix
            };
            format!("{prefix}; next scan in {}", format_mmss(rem))
        } else {
            self.status_text.clone()
        }
    }
}

fn draw_live_dash(
    shared: &Arc<Mutex<SharedDashState>>,
    state_path: &Path,
    use_color: bool,
    use_alt_screen: bool,
    use_mmol: bool,
    force: bool,
) {
    let mut guard = shared.lock().unwrap();
    let st = load_state(state_path);
    let sensor = guard
        .target_addr
        .as_deref()
        .and_then(|a| st.sensors.get(a).cloned());
    let meta = DashboardMeta::from_state(
        sensor,
        guard.target_name.clone(),
        guard.target_addr.clone(),
        Some(guard.code.clone()),
    )
    .with_pair_request(st.pair_request.clone())
    .with_pump(st.pump.clone())
    .with_active_source(st.active_source.clone());
    let status = guard.current_status();
    let (_, term_r) = terminal_size();
    let frame = render_dashboard(
        &guard.readings,
        &meta,
        &DashboardOptions {
            status_line: Some(&status),
            now: None,
            use_color,
            use_mmol,
            cols: None,
            rows: Some(term_r),
            boluses: &[],
        },
    );
    if !force && frame == guard.last_frame {
        return;
    }
    guard.last_frame = frame.clone();
    drop(guard);

    let mut out = std::io::stdout().lock();
    if use_alt_screen {
        let _ = out.write_all(format_live_frame_sized(&frame, Some(term_r)).as_bytes());
    } else {
        let _ = writeln!(out, "{frame}");
    }
    let _ = out.flush();
}

async fn run_reader(cli: &Cli) -> anyhow::Result<i32> {
    let base_dir = cli.data_dir.clone().unwrap_or_else(default_data_dir);
    let state_path = cli
        .state
        .clone()
        .unwrap_or_else(|| state_path_in_dir(&base_dir));
    let certs_path = cli
        .certs
        .clone()
        .unwrap_or_else(|| base_dir.join("certs.json"));
    let log_dir = cli.log_dir.clone().unwrap_or_else(|| base_dir.join("logs"));
    let log_path = log_dir.join("glucose.jsonl");
    let boluses_path = log_dir.join("boluses.jsonl");

    if let Some(ref cmd) = cli.command {
        return match cmd {
            Commands::Pair {
                code,
                pump,
                cancel,
                include_current,
                timeout,
            } => {
                run_pair_command(
                    cli,
                    &state_path,
                    &certs_path,
                    &log_path,
                    &boluses_path,
                    code.clone(),
                    *pump,
                    *cancel,
                    *include_current,
                    *timeout,
                )
                .await
            }
        };
    }

    // Snapshot dashboard mode (offline one-shot view of cached state + JSONL history)
    if cli.snapshot {
        let state = load_state(&state_path);
        let (code, target_name, target_addr) = resolve_saved_sensor(
            &state,
            cli.code.as_deref(),
            cli.name.as_deref(),
            cli.address.as_deref(),
        );
        let readings = load_jsonl_readings(Some(&log_path), true, MAX_MEMORY_READINGS);
        let boluses = load_boluses(&boluses_path, MAX_MEMORY_BOLUSES);
        let sensor = target_addr
            .as_deref()
            .and_then(|a| state.sensors.get(a).cloned());
        let meta = DashboardMeta::from_state(sensor, target_name, target_addr, code)
            .with_pair_request(state.pair_request.clone())
            .with_pump(state.pump.clone())
            .with_active_source(state.active_source.clone());
        let out = render_dashboard(
            &readings,
            &meta,
            &DashboardOptions {
                status_line: None,
                now: None,
                use_color: is_stdout_tty(),
                use_mmol: cli.use_mmol(),
                cols: None,
                rows: None,
                boluses: &boluses,
            },
        );
        println!("{out}");
        return Ok(0);
    }

    // Default mode: read-only live watch dashboard (safe while sugard.service runs in background)
    if !cli.is_ble_mode() {
        return run_watch_dashboard(cli, &state_path, &log_path, &boluses_path).await;
    }

    if cli.source == DataSource::Tandem {
        return run_tandem_collector(cli, &state_path, &log_path, &boluses_path).await;
    }

    let certs = KeksCertBundle::from_json_file(&certs_path)?;
    let state = load_state(&state_path);
    let (mut code_opt, mut target_name, mut target_addr) = resolve_saved_sensor(
        &state,
        cli.code.as_deref(),
        cli.name.as_deref(),
        cli.address.as_deref(),
    );

    if code_opt.is_none() {
        if let Some(ref pr) = state.pair_request {
            if pr.is_active() {
                code_opt = Some(pr.code.clone());
                target_name = None;
                target_addr = None;
            }
        }
    }

    let Some(mut code) = code_opt else {
        eprintln!("Error: specify --code <4-digit pairing code> (or run `sugard pair <CODE>`)");
        return Ok(2);
    };

    let my_pid = std::process::id();
    let _ = update_state(&state_path, |st| {
        st.active_source = Some("g7".into());
        if cli.daemon {
            st.daemon_pid = Some(my_pid);
            if st.active_sensor.is_none() {
                if let Some(ref addr) = target_addr {
                    st.active_sensor = Some(addr.to_uppercase());
                }
            }
        }
    });

    let mut readings = load_jsonl_readings(Some(&log_path), true, MAX_MEMORY_READINGS);
    let mut rejected_addrs: HashSet<String> = HashSet::new();
    let mut unfillable_gaps: HashSet<(u32, u32)> = HashSet::new();

    let is_tty = is_stdout_tty();
    let use_alt_screen = cli.dashboard && is_tty;
    let _alt = AltScreenGuard::enter(use_alt_screen);

    let shared = Arc::new(Mutex::new(SharedDashState {
        readings: readings.clone(),
        target_addr: target_addr.clone(),
        target_name: target_name.clone(),
        code: code.clone(),
        status_text: "Starting...".into(),
        sleep_until: None,
        sleep_prefix: String::new(),
        last_frame: String::new(),
    }));

    let stop_notify = Arc::new(Notify::new());
    let ticker_handle = if cli.dashboard {
        let shared_c = Arc::clone(&shared);
        let state_p = state_path.clone();
        let stop_c = Arc::clone(&stop_notify);
        let use_mmol = cli.use_mmol();
        Some(tokio::spawn(async move {
            let mut winch = signal(SignalKind::window_change()).ok();
            let mut forced = false;
            loop {
                draw_live_dash(&shared_c, &state_p, is_tty, use_alt_screen, use_mmol, forced);
                forced = false;
                tokio::select! {
                    _ = stop_c.notified() => break,
                    _ = sleep(Duration::from_secs(1)) => {}
                    _ = async {
                        if let Some(ref mut w) = winch {
                            let _ = w.recv().await;
                        } else {
                            futures_util::future::pending::<()>().await;
                        }
                    } => { forced = true; }
                }
            }
        }))
    } else {
        None
    };

    let set_status = |text: String, sleep_until: Option<Instant>, sleep_prefix: Option<String>| {
        {
            let mut g = shared.lock().unwrap();
            g.status_text = text;
            g.sleep_until = sleep_until;
            if let Some(p) = sleep_prefix {
                g.sleep_prefix = p;
            }
        }
        if cli.dashboard {
            draw_live_dash(
                &shared,
                &state_path,
                is_tty,
                use_alt_screen,
                cli.use_mmol(),
                false,
            );
        }
    };

    let conn = Connection::system().await?;
    let agent = BluezPairingAgent::register(conn.clone(), DEFAULT_ADAPTER_PATH).await?;

    let mut force_fresh = cli.fresh;
    let mut refresh_ver = cli.refresh_info;
    let timeout_dur = Duration::from_secs_f64(cli.timeout.max(5.0));

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sighup = signal(SignalKind::hangup())?;

    let mut pairing_mode = false;
    let mut active_pair_requested_utc: Option<String> = None;
    let mut prev_active_sensor: Option<(Option<String>, Option<String>, String)> = None;

    let exit_code = 'main: loop {
        // Check for live pair / cancel requests in g7_state.json (triggered via `sugard pair <CODE>` + SIGHUP)
        let st_now = load_state(&state_path);
        if let Some(ref pr) = st_now.pair_request {
            if pr.is_active() {
                if !pairing_mode || active_pair_requested_utc.as_deref() != Some(pr.requested_utc.as_str()) {
                    if !pairing_mode {
                        prev_active_sensor = Some((target_addr.clone(), target_name.clone(), code.clone()));
                    }
                    pairing_mode = true;
                    active_pair_requested_utc = Some(pr.requested_utc.clone());
                    code = pr.code.clone();
                    target_addr = None;
                    target_name = None;
                    force_fresh = true;
                    refresh_ver = true;
                    rejected_addrs = pr.exclude_addrs.iter().map(|a| a.to_uppercase()).collect();
                    {
                        let mut g = shared.lock().unwrap();
                        g.code = code.clone();
                        g.target_addr = None;
                        g.target_name = None;
                    }
                    info!(
                        "Live pair request received for code {} (excluding {:?}); entering discovery mode...",
                        code, rejected_addrs
                    );
                    let scan_msg = format!(
                        "Scanning for new Dexcom G7 matching code {code} (wakes up every 5 min)..."
                    );
                    let _ = update_state(&state_path, |st| {
                        if let Some(ref mut req) = st.pair_request {
                            req.status = "scanning".into();
                            req.message = Some(scan_msg.clone());
                            req.updated_utc = Some(fmt_utc(Utc::now()));
                        }
                    });
                }
            } else if pairing_mode && pr.status == "cancelled" {
                info!("Pair request cancelled; resuming monitoring of previous sensor.");
                pairing_mode = false;
                active_pair_requested_utc = None;
                force_fresh = false;
                rejected_addrs.clear();
                if let Some((old_addr, old_name, old_code)) = prev_active_sensor.take() {
                    target_addr = old_addr;
                    target_name = old_name;
                    code = old_code;
                    let mut g = shared.lock().unwrap();
                    g.target_addr = target_addr.clone();
                    g.target_name = target_name.clone();
                    g.code = code.clone();
                }
            }
        } else if pairing_mode {
            pairing_mode = false;
            active_pair_requested_utc = None;
            force_fresh = false;
            rejected_addrs.clear();
            if let Some((old_addr, old_name, old_code)) = prev_active_sensor.take() {
                target_addr = old_addr;
                target_name = old_name;
                code = old_code;
            }
        }

        let target_label = target_name
            .clone()
            .or_else(|| target_addr.clone())
            .unwrap_or_else(|| format!("any DXCM* matching code {code}"));

        let sensor_entry = target_addr
            .as_deref()
            .and_then(|a| st_now.sensors.get(&a.to_uppercase()))
            .cloned()
            .unwrap_or_default();

        let paired_device = if !pairing_mode {
            if let Some(ref addr) = target_addr {
                if !force_fresh && sensor_entry.saved_key.is_some() {
                    match lookup_paired_bluez_device(&conn, addr).await {
                        Ok(dev) => dev,
                        Err(err) => {
                            debug!("Direct BlueZ lookup skipped ({}); falling back to scanner.", err);
                            None
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let (device, res) = if let Some(dev) = paired_device {
            let dev_addr = dev.address.to_uppercase();
            let dev_label = dev.name.as_deref().unwrap_or(&dev_addr);
            set_status(
                format!("Listening for {dev_label} (direct connect)..."),
                None,
                None,
            );
            info!(
                "Listening for bonded {} ({}) via BlueZ Accept List (direct connect, timeout {:.0}s)...",
                dev.name.as_deref().unwrap_or("<unnamed>"),
                dev_addr,
                cli.timeout
            );
            let need_health = cli.once
                || cli.refresh_info
                || is_health_stale(&sensor_entry, Utc::now(), HEALTH_REFRESH_SECONDS);

            let deadline = Instant::now() + timeout_dur;
            let mut slice_res = None;
            while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                let slice_timeout = rem.clamp(Duration::from_secs(5), Duration::from_secs(35));
                let opts = ReadSessionOptions {
                    code: &code,
                    certs: &certs,
                    state_path: &state_path,
                    force_fresh: false,
                    backfill_minutes: cli.backfill.g7_minutes(),
                    logged_readings: &readings,
                    skip_backfill_gaps: &unfillable_gaps,
                    query_health: need_health,
                    refresh_version: refresh_ver,
                    connect_timeout: slice_timeout,
                };
                let step = tokio::select! {
                    r = read_once_from_device(&conn, &dev, &opts) => r,
                    _ = sighup.recv() => {
                        info!("Received SIGHUP while waiting for {}; reloading state...", dev_label);
                        disconnect_bluez_device(&conn, &dev.object_path).await;
                        continue 'main;
                    }
                    _ = sigint.recv() => {
                        disconnect_bluez_device(&conn, &dev.object_path).await;
                        break 'main 0;
                    }
                    _ = sigterm.recv() => {
                        disconnect_bluez_device(&conn, &dev.object_path).await;
                        break 'main 0;
                    }
                };
                match step {
                    Ok(r) => {
                        slice_res = Some(r);
                        break;
                    }
                    Err(BleError::Auth(msg)) => {
                        error!("Auth error: {}", msg);
                        set_status(format!("Auth error: {msg}"), None, None);
                        if cli.once {
                            break 'main 1;
                        }
                        sleep(Duration::from_secs(5)).await;
                        break;
                    }
                    Err(err) => {
                        debug!("Direct connect slice ended ({}); re-arming Accept List...", err);
                        sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                }
            }

            let Some(r) = slice_res else {
                warn!("Did not connect to {} within {:.0}s.", dev_label, cli.timeout);
                set_status(
                    format!("Timed out waiting for {dev_label}; retrying..."),
                    None,
                    None,
                );
                if cli.once && !cli.retry_on_error {
                    break 'main 1;
                }
                continue;
            };
            (dev, r)
        } else {
            set_status(format!("Scanning for {target_label}..."), None, None);
            let scan_res = tokio::select! {
                r = wait_for_sensor(
                    &conn,
                    DEFAULT_ADAPTER_PATH,
                    target_name.as_deref(),
                    target_addr.as_deref(),
                    timeout_dur,
                    &rejected_addrs,
                ) => r,
                _ = sighup.recv() => {
                    info!("Received SIGHUP during scan; reloading state...");
                    stop_discovery(&conn, DEFAULT_ADAPTER_PATH).await;
                    continue 'main;
                }
                _ = sigint.recv() => {
                    stop_discovery(&conn, DEFAULT_ADAPTER_PATH).await;
                    break 'main 0;
                }
                _ = sigterm.recv() => {
                    stop_discovery(&conn, DEFAULT_ADAPTER_PATH).await;
                    break 'main 0;
                }
            };
            let dev = match scan_res {
                Ok(d) => d,
                Err(err) => {
                    warn!("Scan ended: {}", err);
                    set_status(format!("Scan ended ({err}); retrying..."), None, None);
                    if cli.once && !cli.retry_on_error {
                        break 'main 1;
                    }
                    sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let dev_addr = dev.address.to_uppercase();
            let dev_label = dev.name.as_deref().unwrap_or(&dev_addr);
            set_status(
                format!("Connected to {dev_label}, authenticating..."),
                None,
                None,
            );
            if pairing_mode {
                let conn_msg = format!(
                    "Found {dev_label} ({dev_addr}); authenticating with code {code}..."
                );
                let _ = update_state(&state_path, |st| {
                    if let Some(ref mut req) = st.pair_request {
                        if req.is_active() {
                            req.status = "connecting".into();
                            req.message = Some(conn_msg.clone());
                            req.updated_utc = Some(fmt_utc(Utc::now()));
                        }
                    }
                });
            }

            let st_now = load_state(&state_path);
            let sensor_entry = st_now.sensors.get(&dev_addr).cloned().unwrap_or_default();
            let need_health = cli.once
                || cli.refresh_info
                || pairing_mode
                || is_health_stale(&sensor_entry, Utc::now(), HEALTH_REFRESH_SECONDS);

            let opts = ReadSessionOptions {
                code: &code,
                certs: &certs,
                state_path: &state_path,
                force_fresh,
                backfill_minutes: cli.backfill.g7_minutes(),
                logged_readings: &readings,
                skip_backfill_gaps: &unfillable_gaps,
                query_health: need_health,
                refresh_version: refresh_ver,
                connect_timeout: Duration::from_secs(30),
            };
            let step = tokio::select! {
                r = read_once_from_device(&conn, &dev, &opts) => r,
                _ = sighup.recv() => {
                    info!("Received SIGHUP during BLE session; reloading state...");
                    disconnect_bluez_device(&conn, &dev.object_path).await;
                    continue 'main;
                }
                _ = sigint.recv() => {
                    disconnect_bluez_device(&conn, &dev.object_path).await;
                    break 'main 0;
                }
                _ = sigterm.recv() => {
                    disconnect_bluez_device(&conn, &dev.object_path).await;
                    break 'main 0;
                }
            };
            match step {
                Ok(r) => {
                    force_fresh = false;
                    (dev, r)
                }
                Err(BleError::Auth(msg)) => {
                    error!("Auth error: {}", msg);
                    set_status(format!("Auth error: {msg}"), None, None);
                    if pairing_mode {
                        let _ = update_state(&state_path, |st| {
                            if let Some(ref mut req) = st.pair_request {
                                if req.is_active() {
                                    req.status = "scanning".into();
                                    req.message = Some(format!(
                                        "Auth interrupted ({msg}); continuing scan for code {code}..."
                                    ));
                                    req.updated_utc = Some(fmt_utc(Utc::now()));
                                }
                            }
                        });
                    }
                    if cli.once {
                        break 'main 1;
                    }
                    sleep(Duration::from_secs(5)).await;
                    continue;
                }
                Err(err) => {
                    warn!("BLE session ended with {}; waiting for next wake-up...", err);
                    set_status(
                        format!("BLE interrupted ({err}); waiting for next wake-up..."),
                        None,
                        None,
                    );
                    if pairing_mode {
                        let _ = update_state(&state_path, |st| {
                            if let Some(ref mut req) = st.pair_request {
                                if req.is_active() {
                                    req.status = "scanning".into();
                                    req.message = Some(format!(
                                        "Session interrupted ({err}); waiting for next wake-up..."
                                    ));
                                    req.updated_utc = Some(fmt_utc(Utc::now()));
                                }
                            }
                        });
                    }
                    if cli.once && !cli.retry_on_error {
                        break 'main 1;
                    }
                    sleep(Duration::from_millis(500)).await;
                    continue;
                }
            }
        };

        let dev_addr = device.address.to_uppercase();
        if res.wrong_code_device {
            warn!(
                "Sensor {} ({}) did not match pairing code {}; skipping it and continuing scan...",
                device.name.as_deref().unwrap_or("<unnamed>"),
                dev_addr,
                code
            );
            rejected_addrs.insert(dev_addr.clone());
            let skip_msg = format!(
                "Skipped {} (wrong pairing code); continuing scan for code {code}...",
                device.name.as_deref().unwrap_or(&dev_addr)
            );
            set_status(skip_msg.clone(), None, None);
            if pairing_mode {
                let _ = update_state(&state_path, |st| {
                    if let Some(ref mut req) = st.pair_request {
                        if req.is_active() {
                            req.status = "scanning".into();
                            req.message = Some(skip_msg.clone());
                            req.updated_utc = Some(fmt_utc(Utc::now()));
                        }
                    }
                });
            }
            sleep(Duration::from_secs(1)).await;
            continue;
        }

        // Sensor matched our pairing code -> lock onto its MAC & name!
        target_addr = Some(dev_addr.clone());
        if let Some(ref nm) = device.name {
            target_name = Some(nm.clone());
        }
        {
            let mut g = shared.lock().unwrap();
            g.target_addr = target_addr.clone();
            g.target_name = target_name.clone();
            g.code = code.clone();
        }
        refresh_ver = false;

        if res.reading.is_some() || res.just_bonded {
            if pairing_mode {
                let old_mac_opt = prev_active_sensor
                    .take()
                    .and_then(|(old_addr, _, _)| old_addr);
                let removed_note = if let Some(ref old_mac) = old_mac_opt {
                    if !old_mac.eq_ignore_ascii_case(&dev_addr) {
                        match remove_bluez_device(&conn, DEFAULT_ADAPTER_PATH, old_mac).await {
                            Ok(true) => format!(" (removed old sensor {old_mac} from BlueZ)"),
                            Ok(false) => String::new(),
                            Err(err) => {
                                warn!("Could not remove old sensor {} from BlueZ: {}", old_mac, err);
                                String::new()
                            }
                        }
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };

                let dev_label = device.name.as_deref().unwrap_or(&dev_addr);
                let done_msg = format!("Paired {dev_label} ({dev_addr}){removed_note}");
                info!("{}", done_msg);
                let _ = update_state(&state_path, |st| {
                    st.active_source = Some("g7".into());
                    st.active_sensor = Some(dev_addr.clone());
                    if let Some(ref mut req) = st.pair_request {
                        req.status = "bonded".into();
                        req.paired_address = Some(dev_addr.clone());
                        req.paired_name = device.name.clone();
                        req.message = Some(done_msg.clone());
                        req.updated_utc = Some(fmt_utc(Utc::now()));
                    }
                });
                unfillable_gaps.clear();
                rejected_addrs.clear();
                pairing_mode = false;
                active_pair_requested_utc = None;
            } else {
                let _ = update_state(&state_path, |st| {
                    st.active_source = Some("g7".into());
                    if st.active_sensor.as_deref() != Some(dev_addr.as_str()) {
                        st.active_sensor = Some(dev_addr.clone());
                    }
                });
            }
        }

        if let Some(ref reading) = res.reading {
            if let (Some(win), Some(summary)) = (res.backfill_window, res.backfill_summary.as_ref())
            {
                if summary.result_code == 0 && res.backfill_readings.is_empty() {
                    unfillable_gaps.insert(win);
                }
            }
            let mut batch = res.backfill_readings.clone();
            batch.push(reading.clone());
            readings = merge_and_write_jsonl(
                Some(&log_path),
                &readings,
                &batch,
                cli.log_max_bytes,
                cli.log_backups,
            )?;
            {
                let mut g = shared.lock().unwrap();
                g.readings = readings.clone();
            }

            if !cli.dashboard {
                for bf_r in &res.backfill_readings {
                    println!("{}", bf_r.format_line(cli.use_mmol()));
                }
                println!("{}", reading.format_line(cli.use_mmol()));
                if let Some(ref v) = res.version {
                    println!("{}", v.format_line());
                }
                if let Some(ref ve) = res.version_ext {
                    println!("{}", ve.format_line());
                }
                if let Some(ref b) = res.battery {
                    println!("{}", b.format_line());
                }
                if let Some(ref c) = res.calibration {
                    println!("{}", c.format_line());
                }
            }

            let bf_note = if !res.backfill_readings.is_empty() {
                format!(" (+{} backfilled)", res.backfill_readings.len())
            } else {
                String::new()
            };
            let age_s = reading.age_s as i64;
            let rem_to_next = 300 - (age_s % 300);
            let sleep_s = (rem_to_next - 45).max(0) as u64;
            if cli.once {
                set_status(format!("Reading OK{bf_note}"), None, None);
                break 'main 0;
            }
            if sleep_s > 0 {
                set_status(
                    String::new(),
                    Some(Instant::now() + Duration::from_secs(sleep_s)),
                    Some(format!("Reading OK{bf_note}")),
                );
                info!(
                    "Sleeping {}s before scanning for next 5-minute wake-up...",
                    sleep_s
                );
                tokio::select! {
                    _ = sleep(Duration::from_secs(sleep_s)) => {}
                    _ = sighup.recv() => {
                        info!("Received SIGHUP during sleep; waking immediately...");
                    }
                    _ = sigint.recv() => break 'main 0,
                    _ = sigterm.recv() => break 'main 0,
                }
            } else {
                set_status(
                    format!("Reading OK{bf_note}; scanning for imminent wake-up..."),
                    None,
                    None,
                );
            }
        } else if res.just_bonded {
            set_status(
                "Initial bond complete! Waiting for next 5-minute wake-up...".into(),
                None,
                None,
            );
            info!("Initial bond complete! Waiting for next 5-minute wake-up to read 0x4E glucose...");
            tokio::select! {
                _ = sleep(Duration::from_secs(5)) => {}
                _ = sighup.recv() => {
                    info!("Received SIGHUP after bond; reloading state...");
                }
                _ = sigint.recv() => break 'main 0,
                _ = sigterm.recv() => break 'main 0,
            }
        } else {
            warn!("No 0x4E glucose packet received in this wake-up window.");
            set_status(
                "No 0x4E packet received; waiting for next wake-up...".into(),
                None,
                None,
            );
            if cli.once {
                break 'main 1;
            }
            tokio::select! {
                _ = sleep(Duration::from_secs(5)) => {}
                _ = sighup.recv() => {
                    info!("Received SIGHUP; reloading state...");
                }
                _ = sigint.recv() => break 'main 0,
                _ = sigterm.recv() => break 'main 0,
            }
        }
    };

    if cli.daemon {
        let _ = update_state(&state_path, |st| {
            if st.daemon_pid == Some(my_pid) {
                st.daemon_pid = None;
            }
        });
    }

    stop_notify.notify_waiters();
    if let Some(h) = ticker_handle {
        let _ = h.await;
    }
    agent.unregister().await;
    Ok(exit_code)
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let is_tui = cli.command.is_none() && (cli.dashboard || (!cli.is_ble_mode() && !cli.snapshot));
    let default_level = if cli.verbose {
        "sugard=debug,zbus=warn"
    } else if is_tui {
        "off"
    } else {
        "sugard=info"
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();

    match run_reader(&cli).await {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::from(1)
        }
    }
}
