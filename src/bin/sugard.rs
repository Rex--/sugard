//! `sugard` — Thin CLI shell delegating to the layered `sugard::app` runtime.

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use tokio::signal::unix::{signal, SignalKind};
use tokio::time::sleep;
use tracing::warn;
use zbus::Connection;

use sugard::app::{
    enqueue_command, new_pair_g7_command, new_pair_pump_command, parse_sources, run_runtime,
    send_ipc_request, ControlCommand, IpcRequest, RuntimeConfig,
};
use sugard::ble::{
    disconnect_bluez_device, read_once_from_device, remove_bluez_device, stop_discovery,
    wait_for_sensor, BluezPairingAgent, ReadSessionOptions, DEFAULT_ADAPTER_PATH,
};
use sugard::dashboard::{
    format_live_frame_sized, is_stdout_tty, render_dashboard, terminal_size, DashboardMeta,
    DashboardOptions, ENTER_ALT_SCREEN, EXIT_ALT_SCREEN,
};
use sugard::devices::tandem::session::{wait_for_tandem_pump, TandemSession};
use sugard::domain::gaps::{add_history_gap, compute_unfetched_gaps};
use sugard::domain::source::SourceKind;
use sugard::keks::KeksCertBundle;
use sugard::protocol::{fmt_utc, parse_utc, G7GlucoseReading};
use sugard::storage::{resolve_saved_sensor, BackfillMode, BolusEvent, G7State, PairRequest};
use sugard::store::{
    is_lock_held, CredentialsStore, ExportFormat, ExportKind, SugarDb, SugarPaths,
};

const DASH_MAX_READINGS: usize = 10_080;
const DASH_MAX_BOLUSES: usize = 5_000;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ExportWhat {
    Readings,
    Boluses,
    Telemetry,
}

impl From<ExportWhat> for ExportKind {
    fn from(v: ExportWhat) -> Self {
        match v {
            ExportWhat::Readings => ExportKind::Readings,
            ExportWhat::Boluses => ExportKind::Boluses,
            ExportWhat::Telemetry => ExportKind::Telemetry,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ExportFmt {
    Jsonl,
    Csv,
}

impl From<ExportFmt> for ExportFormat {
    fn from(v: ExportFmt) -> Self {
        match v {
            ExportFmt::Jsonl => ExportFormat::Jsonl,
            ExportFmt::Csv => ExportFormat::Csv,
        }
    }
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

    /// Export readings, boluses, or pump telemetry from sugar.db to stdout
    Export {
        /// Table to export
        #[arg(long, value_enum)]
        what: ExportWhat,

        /// Output format
        #[arg(long, value_enum, default_value_t = ExportFmt::Jsonl)]
        format: ExportFmt,

        /// Optional start filter: UTC ISO timestamp or relative duration (e.g. 24h, 7d, 90m)
        #[arg(long)]
        since: Option<String>,
    },
}

#[derive(Debug, Parser)]
#[command(
    name = "sugard",
    version,
    about = "Read live glucose, backfill, and telemetry from a Dexcom G7 and/or Tandem t:slim X2 pump over Linux BlueZ."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// BLE data source backend(s): 'tandem', 'g7', 'tandem,g7', or 'all' (default: all)
    #[arg(long, default_value = "all")]
    pub source: String,

    /// BlueZ adapter D-Bus object path (default: /org/bluez/hci0)
    #[arg(long, env = "SUGAR_ADAPTER", default_value = DEFAULT_ADAPTER_PATH)]
    pub adapter: String,

    /// Pairing code (6-digit Tandem pump code or 4-digit Dexcom G7 code; optional once cached)
    #[arg(long, env = "SUGAR_CODE")]
    pub code: Option<String>,

    /// Optional BLE device name; auto-discovered if omitted
    #[arg(long)]
    pub name: Option<String>,

    /// Optional BLE MAC address; auto-discovered from --code / database
    #[arg(long)]
    pub address: Option<String>,

    /// Base data directory for sugar.db, credentials.json, and certs.json (default: ~/.sugar)
    #[arg(long, env = "SUGAR_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Path to SQLite database (default: <data-dir>/sugar.db)
    #[arg(long, env = "SUGAR_DB")]
    pub db: Option<PathBuf>,

    /// Path to Dexcom G7 KEKS certs.json (default: <data-dir>/certs.json; only needed for g7)
    #[arg(long, env = "SUGAR_CERTS")]
    pub certs: Option<PathBuf>,

    /// Backfill window: 'all'/'max' (default), '0'/'off' to disable, or duration (e.g. 1440, 24h, 7d)
    #[arg(long, default_value_t = BackfillMode::All)]
    pub backfill: BackfillMode,

    /// Read-only live dashboard watching sugar.db (default when no BLE mode flag is passed)
    #[arg(long)]
    pub watch: bool,

    /// Run headless BLE collector daemon continuously logging readings to sugar.db
    #[arg(long)]
    pub daemon: bool,

    /// Force re-querying device firmware, version, and telemetry
    #[arg(long)]
    pub refresh_info: bool,

    /// Show live terminal dashboard (with --daemon/--once runs BLE + dashboard together)
    #[arg(long)]
    pub dashboard: bool,

    /// Render dashboard once from sugar.db and exit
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

    /// Enable debug protocol logging
    #[arg(short, long)]
    pub verbose: bool,
}

impl Cli {
    fn is_ble_mode(&self) -> bool {
        if self.command.is_some() || self.watch || self.snapshot {
            return false;
        }
        self.daemon || self.once || self.fresh || self.refresh_info
    }

    fn resolve_paths(&self) -> SugarPaths {
        SugarPaths::resolve(
            self.data_dir.as_deref(),
            self.db.as_deref(),
            self.certs.as_deref(),
        )
    }
}

fn send_sighup(pid: u32) -> bool {
    pid != 0 && unsafe { libc::kill(pid as libc::pid_t, libc::SIGHUP) == 0 }
}

fn live_daemon_pid(paths: &SugarPaths) -> Option<u32> {
    if !is_lock_held(&paths.daemon_lock) {
        return None;
    }
    SugarDb::open_readonly(&paths.sugar_db)
        .ok()
        .and_then(|db| db.get_daemon_pid().ok().flatten())
}

fn load_state_from_db(db: &SugarDb) -> G7State {
    let pump = db.latest_pump_state(None).ok().flatten();
    let active_sources = db.active_sources().unwrap_or_default();
    let active_source = if active_sources.contains(&SourceKind::Tandem) && pump.is_some() {
        Some("tandem".to_string())
    } else if active_sources.contains(&SourceKind::G7) {
        Some("g7".to_string())
    } else {
        active_sources.iter().next().map(|s| s.to_string())
    };
    G7State {
        sensors: db.all_sensors().unwrap_or_default(),
        active_sensor: db.get_active_sensor().ok().flatten(),
        active_source,
        pump,
        daemon_pid: db.get_daemon_pid().ok().flatten(),
        pair_request: db.load_pair_request().ok().flatten(),
        extra: BTreeMap::new(),
    }
}

fn parse_since(raw: &str) -> Result<i64, String> {
    let s = raw.trim();
    if let Some(dt) = parse_utc(s) {
        return Ok(dt.timestamp());
    }
    let lower = s.to_ascii_lowercase();
    let (num_str, mult_s): (&str, i64) = if let Some(n) = lower.strip_suffix('d') {
        (n, 86_400)
    } else if let Some(n) = lower.strip_suffix('h') {
        (n, 3_600)
    } else if let Some(n) = lower.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = lower.strip_suffix('s') {
        (n, 1)
    } else {
        (lower.as_str(), 60)
    };
    let n: i64 = num_str.parse().map_err(|_| {
        format!(
            "invalid --since value '{raw}' (use UTC ISO timestamp or relative duration like '24h', '7d', '90m')"
        )
    })?;
    if n < 0 {
        return Err(format!("--since duration must be non-negative (got '{raw}')"));
    }
    Ok(Utc::now().timestamp() - n.saturating_mul(mult_s))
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

async fn run_pair_pump(
    cli: &Cli,
    paths: &SugarPaths,
    code: &str,
    wait_timeout_s: u64,
) -> anyhow::Result<i32> {
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        eprintln!("Error: Tandem pump pairing code must be 6 digits (got '{code}').");
        return Ok(2);
    }

    let db = SugarDb::open(&paths.sugar_db)?;

    // If daemon holds `daemon.lock`, submit the live pairing request via IPC / control queue
    // so we never collide on BlueZ GATT writes with the running service.
    if let Some(pid) = live_daemon_pid(paths) {
        let cmd = new_pair_pump_command(code.to_string());
        let requested_utc = match &cmd {
            ControlCommand::PairPump { requested_utc, .. } => requested_utc.clone(),
            _ => unreachable!(),
        };
        let req = PairRequest {
            code: code.to_string(),
            requested_utc: requested_utc.clone(),
            exclude_addrs: Vec::new(),
            status: "pending".into(),
            message: Some(format!("Queued pump pair command for sugard daemon (pid {pid})...")),
            paired_address: None,
            paired_name: None,
            updated_utc: Some(requested_utc.clone()),
        };
        db.save_pair_request(Some(&req))?;
        let sent_ipc = paths.ipc_socket.exists()
            && send_ipc_request(
                &paths.ipc_socket,
                &IpcRequest::PairPump {
                    code: code.to_string(),
                    requested_utc: Some(requested_utc.clone()),
                },
            )
            .await
            .is_ok_and(|r| r.ok);
        if !sent_ipc {
            enqueue_command(&paths.control_dir, &cmd)?;
            let _ = send_sighup(pid);
        }
        println!("Signaled running sugard daemon (pid {pid}) to pair Tandem pump with code {code}.");

        let deadline = Instant::now() + Duration::from_secs(wait_timeout_s.max(30));
        let mut last_msg = String::new();
        loop {
            if let Some(pr) = db.load_pair_request().ok().flatten() {
                if pr.requested_utc == requested_utc {
                    let msg = pr.message.as_deref().unwrap_or(&pr.status);
                    if msg != last_msg && pr.status != "pending" {
                        println!("[{}] {msg}", pr.status);
                        last_msg = msg.to_string();
                    }
                    match pr.status.as_str() {
                        "bonded" => return Ok(0),
                        "failed" | "cancelled" => return Ok(1),
                        _ => {}
                    }
                }
            }
            if Instant::now() >= deadline {
                println!("Still waiting after {wait_timeout_s}s; daemon continues pairing.");
                return Ok(0);
            }
            sleep(Duration::from_millis(250)).await;
        }
    }

    println!("Pairing with Tandem t:slim X2 / Mobi pump (code {code})...");
    println!("Make sure the pump is on: Options -> Device Settings -> Bluetooth Settings -> Pair Device.");

    let creds = CredentialsStore::from_paths(paths);
    let conn = Connection::system().await?;
    let agent = BluezPairingAgent::register(conn.clone(), &cli.adapter).await?;
    let timeout_dur = Duration::from_secs(wait_timeout_s.max(30));

    let result: anyhow::Result<i32> = async {
        let dev = wait_for_tandem_pump(
            &conn,
            &cli.adapter,
            cli.address.as_deref(),
            cli.name.as_deref(),
            timeout_dur,
        )
        .await?;
        let mut sess = TandemSession::connect(&conn, dev, Duration::from_secs(30)).await?;
        sess.authenticate(Some(code), &creds, true).await?;
        let snap = sess.fetch_full_snapshot(true).await?;
        let _ = db.record_pump_telemetry(&snap.patch)?;
        let _ = db.add_active_source(&SourceKind::Tandem);

        let mut batch = Vec::new();
        let mut bolus_batch = Vec::new();
        if let Some(ref r) = snap.reading {
            println!("{}", r.format_line(cli.mmol));
            batch.push(r.clone());
        }
        if let Some(ref b) = snap.last_bolus {
            bolus_batch.push(b.clone());
        }
        let mut fetched_ranges = Vec::new();
        let mut pending_gaps = db.pending_history_gaps().unwrap_or_default();
        let mut sensor_kind: Option<&str> = None;

        if cli.backfill.is_enabled() {
            let prev_seq = db
                .fetched_seq_ranges()
                .ok()
                .and_then(|rs| rs.iter().map(|&(_, hi)| hi).max());
            match sess
                .backfill_cgm_history(snap.pump_time_s, snap.pump_time_utc, prev_seq, 256)
                .await
            {
                Ok(sync) => {
                    if let (Some(req_lo), Some(req_hi)) =
                        (sync.requested_lo_seq, sync.requested_hi_seq)
                    {
                        for (glo, ghi) in
                            compute_unfetched_gaps(req_lo, req_hi, sync.first_seq, sync.last_seq)
                        {
                            add_history_gap(&mut pending_gaps, glo, ghi);
                        }
                    }
                    if let (Some(fs), Some(ls)) = (sync.first_seq, sync.last_seq) {
                        fetched_ranges.push((fs.min(ls), fs.max(ls)));
                    }
                    sensor_kind = sync.sensor_kind;
                    batch.extend(sync.readings);
                    bolus_batch.extend(sync.boluses);
                }
                Err(err) => warn!("Initial pump history backfill skipped: {}", err),
            }
        }
        db.commit_history_batch(
            &batch,
            &bolus_batch,
            &fetched_ranges,
            Some(&pending_gaps),
            sensor_kind,
        )?;
        println!("Paired Tandem pump! Run continuous daemon with: sugard --daemon");
        sess.disconnect().await;
        Ok(0)
    }
    .await;

    agent.unregister().await;
    result
}

async fn run_pair_g7(
    cli: &Cli,
    paths: &SugarPaths,
    code_opt: Option<String>,
    cancel: bool,
    include_current: bool,
    wait_timeout_s: u64,
) -> anyhow::Result<i32> {
    let db = SugarDb::open(&paths.sugar_db)?;
    let daemon_pid = live_daemon_pid(paths);

    if cancel {
        let sent_ipc = paths.ipc_socket.exists()
            && send_ipc_request(
                &paths.ipc_socket,
                &IpcRequest::CancelPair { source: None },
            )
            .await
            .is_ok_and(|r| r.ok);
        if !sent_ipc {
            let _ = enqueue_command(&paths.control_dir, &ControlCommand::CancelPair { source: None });
        }
        if let Some(mut req) = db.load_pair_request().ok().flatten() {
            if req.is_active() {
                req.status = "cancelled".into();
                req.message = Some("Cancelled by user".into());
                req.updated_utc = Some(fmt_utc(Utc::now()));
                let _ = db.save_pair_request(Some(&req));
            }
        }
        if !sent_ipc {
            if let Some(pid) = daemon_pid {
                let _ = send_sighup(pid);
            }
        }
        println!("Cancellation queued.");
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

    let state = load_state_from_db(&db);
    let (_, _, current_addr) = resolve_saved_sensor(&state, None, None, None);
    let mut exclude_addrs = Vec::new();
    if !include_current {
        if let Some(ref addr) = current_addr {
            exclude_addrs.push(addr.to_uppercase());
        }
    }

    // If daemon holds `daemon.lock`, submit via IPC / atomic control/ file + SIGHUP.
    if let Some(pid) = daemon_pid {
        let cmd = new_pair_g7_command(code.clone(), exclude_addrs.clone());
        let requested_utc = match &cmd {
            ControlCommand::PairG7 { requested_utc, .. } => requested_utc.clone(),
            _ => unreachable!(),
        };
        let req = PairRequest {
            code: code.clone(),
            requested_utc: requested_utc.clone(),
            exclude_addrs,
            status: "pending".into(),
            message: Some(format!("Queued pair command for sugard daemon (pid {pid})...")),
            paired_address: None,
            paired_name: None,
            updated_utc: Some(requested_utc.clone()),
        };
        db.save_pair_request(Some(&req))?;
        let sent_ipc = paths.ipc_socket.exists()
            && send_ipc_request(
                &paths.ipc_socket,
                &IpcRequest::PairG7 {
                    code: code.clone(),
                    exclude_addrs: match &cmd {
                        ControlCommand::PairG7 { exclude_addrs, .. } => exclude_addrs.clone(),
                        _ => Vec::new(),
                    },
                    requested_utc: Some(requested_utc.clone()),
                },
            )
            .await
            .is_ok_and(|r| r.ok);
        if !sent_ipc {
            enqueue_command(&paths.control_dir, &cmd)?;
            let _ = send_sighup(pid);
        }
        println!("Signaled running sugard daemon (pid {pid}) to pair G7 sensor {code}.");

        let deadline = Instant::now() + Duration::from_secs(wait_timeout_s.max(30));
        let mut last_msg = String::new();
        loop {
            if let Some(pr) = db.load_pair_request().ok().flatten() {
                if pr.requested_utc == requested_utc {
                    let msg = pr.message.as_deref().unwrap_or(&pr.status);
                    if msg != last_msg && pr.status != "pending" {
                        println!("[{}] {msg}", pr.status);
                        last_msg = msg.to_string();
                    }
                    match pr.status.as_str() {
                        "bonded" => return Ok(0),
                        "failed" | "cancelled" => return Ok(1),
                        _ => {}
                    }
                }
            }
            if Instant::now() >= deadline {
                println!("Still waiting after {wait_timeout_s}s; daemon continues scanning.");
                return Ok(0);
            }
            sleep(Duration::from_millis(500)).await;
        }
    }

    // No running daemon: pair directly in-process.
    let creds = CredentialsStore::from_paths(paths);
    let certs = KeksCertBundle::from_json_file(&paths.certs_json)?;
    let conn = Connection::system().await?;
    let agent = BluezPairingAgent::register(conn.clone(), &cli.adapter).await?;
    let mut rejected: HashSet<String> = exclude_addrs.into_iter().collect();
    let readings = db.recent_readings(DASH_MAX_READINGS).unwrap_or_default();
    let empty_gaps = HashSet::new();
    let deadline = Instant::now() + Duration::from_secs(wait_timeout_s.max(30));
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    let exit_code = 'pair: loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            eprintln!("Timed out waiting for Dexcom G7 matching code {code}.");
            break 1;
        };
        let dev = tokio::select! {
            r = wait_for_sensor(&conn, &cli.adapter, None, None, rem, &rejected) => match r {
                Ok(d) => d,
                Err(err) => { eprintln!("Scan error: {err}"); break 1; }
            },
            _ = sigint.recv() => { stop_discovery(&conn, &cli.adapter).await; break 'pair 130; }
            _ = sigterm.recv() => { stop_discovery(&conn, &cli.adapter).await; break 'pair 143; }
        };
        let dev_addr = dev.address.to_uppercase();
        let opts = ReadSessionOptions {
            code: &code,
            certs: &certs,
            db: &db,
            credentials: &creds,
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
            _ = sigint.recv() => { disconnect_bluez_device(&conn, &dev.object_path).await; break 'pair 130; }
            _ = sigterm.recv() => { disconnect_bluez_device(&conn, &dev.object_path).await; break 'pair 143; }
        };
        match step {
            Ok(res) if res.wrong_code_device => {
                rejected.insert(dev_addr);
                sleep(Duration::from_secs(1)).await;
            }
            Ok(res) if res.just_bonded || res.reading.is_some() => {
                if let Some(ref reading) = res.reading {
                    let _ = db.insert_readings(std::slice::from_ref(reading))?;
                    println!("{}", reading.format_line(cli.mmol));
                }
                let _ = db.set_active_sensor(&dev_addr);
                let _ = db.add_active_source(&SourceKind::G7);
                let _ = db.save_pair_request(None);
                if let Some(ref old_mac) = current_addr {
                    if !old_mac.eq_ignore_ascii_case(&dev_addr) {
                        let _ = remove_bluez_device(&conn, &cli.adapter, old_mac).await;
                    }
                }
                println!("Paired {} ({dev_addr})!", dev.name.as_deref().unwrap_or(&dev_addr));
                break 0;
            }
            Ok(_) | Err(_) => sleep(Duration::from_secs(2)).await,
        }
    };

    agent.unregister().await;
    Ok(exit_code)
}

async fn run_watch_dashboard(cli: &Cli, paths: &SugarPaths) -> anyhow::Result<i32> {
    let is_tty = is_stdout_tty();
    let _alt = AltScreenGuard::enter(is_tty);

    let mut winch = signal(SignalKind::window_change())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    let mut db_opt: Option<SugarDb> = None;
    let mut last_ver: Option<i64> = None;
    let mut readings: Vec<G7GlucoseReading> = Vec::new();
    let mut boluses: Vec<BolusEvent> = Vec::new();
    let mut state = G7State::default();
    let mut last_frame = String::new();
    let mut force_redraw = false;

    loop {
        if db_opt.is_none() && paths.sugar_db.exists() {
            if let Ok(db) = SugarDb::open_readonly(&paths.sugar_db) {
                db_opt = Some(db);
                last_ver = None;
            }
        }
        if let Some(ref db) = db_opt {
            match db.data_version() {
                Ok(ver) if last_ver != Some(ver) => {
                    readings = db.recent_readings(DASH_MAX_READINGS).unwrap_or_default();
                    boluses = db.recent_boluses(DASH_MAX_BOLUSES).unwrap_or_default();
                    state = load_state_from_db(db);
                    last_ver = Some(ver);
                }
                Ok(_) => {}
                Err(_) => {
                    // Database may have been replaced; reopen on next tick.
                    db_opt = None;
                    last_ver = None;
                }
            }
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
                use_mmol: cli.mmol,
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
            _ = sigint.recv() => return Ok(0),
            _ = sigterm.recv() => return Ok(0),
        }
    }
}

async fn run(cli: &Cli) -> anyhow::Result<i32> {
    let paths = cli.resolve_paths();

    if let Some(ref cmd) = cli.command {
        return match cmd {
            Commands::Pair {
                code,
                pump,
                cancel,
                include_current,
                timeout,
            } => {
                if !cancel {
                    if let Some(ref raw) = code {
                        let t = raw.trim();
                        if *pump || (t.len() == 6 && t.chars().all(|c| c.is_ascii_digit())) {
                            return run_pair_pump(cli, &paths, t, *timeout).await;
                        }
                    } else if *pump {
                        eprintln!("Error: provide the 6-digit Tandem pairing code.");
                        return Ok(2);
                    }
                }
                run_pair_g7(cli, &paths, code.clone(), *cancel, *include_current, *timeout).await
            }
            Commands::Export {
                what,
                format,
                since,
            } => {
                let since_epoch_s = match since.as_deref() {
                    Some(raw) => Some(parse_since(raw).map_err(|e| anyhow::anyhow!(e))?),
                    None => None,
                };
                let db = SugarDb::open_readonly(&paths.sugar_db)?;
                let mut out = std::io::BufWriter::new(std::io::stdout().lock());
                db.export_to((*what).into(), (*format).into(), since_epoch_s, &mut out)?;
                out.flush()?;
                Ok(0)
            }
        };
    }

    if cli.snapshot {
        let (state, readings, boluses) = if paths.sugar_db.exists() {
            let db = SugarDb::open_readonly(&paths.sugar_db)?;
            (
                load_state_from_db(&db),
                db.recent_readings(DASH_MAX_READINGS).unwrap_or_default(),
                db.recent_boluses(DASH_MAX_BOLUSES).unwrap_or_default(),
            )
        } else {
            (G7State::default(), Vec::new(), Vec::new())
        };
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
        let out = render_dashboard(
            &readings,
            &meta,
            &DashboardOptions {
                status_line: None,
                now: None,
                use_color: is_stdout_tty(),
                use_mmol: cli.mmol,
                cols: None,
                rows: None,
                boluses: &boluses,
            },
        );
        println!("{out}");
        return Ok(0);
    }

    if !cli.is_ble_mode() {
        return run_watch_dashboard(cli, &paths).await;
    }

    let sources = parse_sources(&cli.source).map_err(|e| anyhow::anyhow!(e))?;
    let cfg = RuntimeConfig {
        sources,
        adapter_path: cli.adapter.clone(),
        paths,
        backfill: cli.backfill,
        scan_timeout: Duration::from_secs_f64(cli.timeout.max(5.0)),
        force_fresh: cli.fresh,
        refresh_info: cli.refresh_info,
        once: cli.once,
        retry_on_error: cli.retry_on_error,
        daemon: cli.daemon,
        dashboard: cli.dashboard,
        use_mmol: cli.mmol,
        code: cli.code.clone(),
        name: cli.name.clone(),
        address: cli.address.clone(),
    };
    let _alt = AltScreenGuard::enter(cfg.dashboard && is_stdout_tty());
    run_runtime(cfg).await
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

    match run(&cli).await {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::from(1)
        }
    }
}
