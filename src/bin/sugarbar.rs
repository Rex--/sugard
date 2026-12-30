//! `sugarbar` — Minimal Polybar / i3bar / i3blocks / i3status-rust widget reading `sugar.db`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use serde_json::json;

use sugard::bar::{
    default_stale_minutes_for_sensor, format_polybar, format_widget_for_mode, make_i3bar_block,
    read_bar_snapshot, run_i3status_wrapper, ShowMode, DEFAULT_IOB_STALE_MINUTES,
};
use sugard::storage::default_data_dir;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    I3blocks,
    Plain,
    Polybar,
    #[value(name = "i3status-rust")]
    I3statusRust,
    #[value(name = "i3bar-json")]
    I3barJson,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ShowArg {
    /// Output both CGM glucose/trend and pump IOB when available (default)
    All,
    /// Output CGM glucose and trend arrow only
    Cgm,
    /// Output pump Insulin On Board (IOB) only
    Iob,
}

impl From<ShowArg> for ShowMode {
    fn from(v: ShowArg) -> Self {
        match v {
            ShowArg::All => ShowMode::All,
            ShowArg::Cgm => ShowMode::Cgm,
            ShowArg::Iob => ShowMode::Iob,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "sugarbar",
    version,
    about = "Glucose, trend arrow, and pump IOB widget backed by SQLite (~/.sugar/sugar.db)."
)]
struct Cli {
    /// Base data directory containing sugar.db (default: ~/.sugar)
    #[arg(long, env = "SUGAR_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Path to SQLite database (default: <data-dir>/sugar.db)
    #[arg(long, env = "SUGAR_DB")]
    db: Option<PathBuf>,

    /// Which fields to display: all (CGM + IOB), cgm (CGM only), or iob (IOB only)
    #[arg(long, value_enum, default_value_t = ShowArg::All)]
    show: ShowArg,

    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Plain)]
    format: OutputFormat,

    /// Run i3status (with output_format = i3bar) and prepend the glucose block to its JSON stream
    #[arg(long)]
    wrap_i3status: bool,

    /// Optional config path passed to `i3status -c` when using --wrap-i3status
    #[arg(long)]
    i3status_config: Option<String>,

    /// Dim CGM reading as stale after this many minutes (auto: 1.5 for Libre 3+, 5.5 for G7; 0 to disable)
    #[arg(long)]
    stale_minutes: Option<f64>,

    /// Dim pump IOB as stale after this many minutes (default: 2.5 = 2 missed 60s polls + 30s grace, 0 to disable)
    #[arg(long, default_value_t = DEFAULT_IOB_STALE_MINUTES)]
    iob_stale_minutes: f64,

    /// Display glucose in mg/dL (default)
    #[arg(long, conflicts_with = "mmol")]
    mgdl: bool,

    /// Display glucose in mmol/L
    #[arg(long, conflicts_with = "mgdl")]
    mmol: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let base_dir = cli.data_dir.unwrap_or_else(default_data_dir);
    let db_path = cli.db.unwrap_or_else(|| base_dir.join("sugar.db"));
    let show: ShowMode = cli.show.into();
    let use_mmol = cli.mmol;

    if cli.wrap_i3status {
        match run_i3status_wrapper(
            &db_path,
            show,
            cli.i3status_config.as_deref(),
            cli.stale_minutes,
            cli.iob_stale_minutes,
            use_mmol,
        ) {
            Ok(code) => return ExitCode::from(code as u8),
            Err(err) => {
                eprintln!("Error: {err:#}");
                return ExitCode::from(1);
            }
        }
    }

    let (rec, state) = read_bar_snapshot(
        &db_path,
        show != ShowMode::Iob,
        show != ShowMode::Cgm || cli.stale_minutes.is_none(),
    );
    let sensor_type = state
        .as_ref()
        .and_then(|s| s.pump.as_ref())
        .and_then(|p| p.cgm_sensor_type.as_deref());
    let stale_minutes = cli
        .stale_minutes
        .unwrap_or_else(|| default_stale_minutes_for_sensor(sensor_type));
    let iob_stale = if stale_minutes == 0.0 {
        0.0
    } else {
        cli.iob_stale_minutes
    };

    let widget = format_widget_for_mode(
        rec.as_ref(),
        state.as_ref(),
        show,
        None,
        stale_minutes,
        iob_stale,
        use_mmol,
    );

    match cli.format {
        OutputFormat::Plain => println!("{}", widget.text),
        OutputFormat::I3blocks => {
            println!("{}", widget.text);
            println!("{}", widget.text);
            println!("{}", widget.color);
            if widget.urgent {
                return ExitCode::from(33);
            }
        }
        OutputFormat::Polybar => println!("{}", format_polybar(&widget)),
        OutputFormat::I3statusRust => {
            println!(
                "{}",
                json!({
                    "text": widget.text,
                    "state": widget.i3rs_state,
                })
            );
        }
        OutputFormat::I3barJson => println!("{}", make_i3bar_block(&widget)),
    }

    ExitCode::SUCCESS
}
