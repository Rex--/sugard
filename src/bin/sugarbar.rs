//! `sugarbar` — Minimal Polybar / i3bar / i3blocks / i3status-rust widget for glucose & pump IOB.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use serde_json::json;

use sugard::bar::{
    format_polybar, format_widget_for_mode, make_i3bar_block, read_latest_reading,
    run_i3status_wrapper, ShowMode, DEFAULT_IOB_STALE_MINUTES, DEFAULT_STALE_MINUTES,
};
use sugard::storage::{default_data_dir, load_state, state_path_in_dir};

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
    about = "Glucose, trend arrow, and pump IOB widget for Polybar, i3bar, i3blocks, i3status, and i3status-rust."
)]
struct Cli {
    /// Base data directory for state.json and logs/ (default: ~/.sugar)
    #[arg(long, env = "SUGAR_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Directory containing JSONL logs (default: <data-dir>/logs)
    #[arg(long, env = "SUGAR_LOG_DIR")]
    log_dir: Option<PathBuf>,

    /// Path to persistent state cache for pump IOB (default: <data-dir>/state.json)
    #[arg(long, env = "SUGAR_STATE")]
    state: Option<PathBuf>,

    /// Which fields to display: all (CGM + IOB), cgm (CGM only), or iob (IOB only)
    #[arg(long, value_enum, default_value_t = ShowArg::All)]
    show: ShowArg,

    /// Output format (default: i3blocks)
    #[arg(long, value_enum, default_value_t = OutputFormat::I3blocks)]
    format: OutputFormat,

    /// Run i3status (with output_format = i3bar) and prepend the glucose block to its JSON stream
    #[arg(long)]
    wrap_i3status: bool,

    /// Optional config path passed to `i3status -c` when using --wrap-i3status
    #[arg(long)]
    i3status_config: Option<String>,

    /// Dim CGM reading as stale after this many minutes (default: 5.5 = 1 missed reading + 30s grace, 0 to disable)
    #[arg(long, default_value_t = DEFAULT_STALE_MINUTES)]
    stale_minutes: f64,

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
    let log_dir = cli.log_dir.unwrap_or_else(|| base_dir.join("logs"));
    let jsonl_path = log_dir.join("glucose.jsonl");
    let state_path = cli.state.unwrap_or_else(|| state_path_in_dir(&base_dir));
    let show: ShowMode = cli.show.into();
    let use_mmol = cli.mmol;

    let iob_stale = if cli.stale_minutes == 0.0 {
        0.0
    } else {
        cli.iob_stale_minutes
    };

    if cli.wrap_i3status {
        match run_i3status_wrapper(
            &jsonl_path,
            &state_path,
            show,
            cli.i3status_config.as_deref(),
            cli.stale_minutes,
            iob_stale,
            use_mmol,
        ) {
            Ok(code) => return ExitCode::from(code as u8),
            Err(err) => {
                eprintln!("Error: {err:#}");
                return ExitCode::from(1);
            }
        }
    }

    let rec = if show != ShowMode::Iob {
        read_latest_reading(&jsonl_path, 128)
    } else {
        None
    };
    let state = if show != ShowMode::Cgm {
        Some(load_state(&state_path))
    } else {
        None
    };
    let widget = format_widget_for_mode(
        rec.as_ref(),
        state.as_ref(),
        show,
        None,
        cli.stale_minutes,
        iob_stale,
        use_mmol,
    );

    match cli.format {
        OutputFormat::Plain => {
            println!("{}", widget.text);
        }
        OutputFormat::I3blocks => {
            // i3blocks protocol: line 1 = full_text, line 2 = short_text, line 3 = hex color
            println!("{}", widget.text);
            println!("{}", widget.text);
            println!("{}", widget.color);
            if widget.urgent {
                return ExitCode::from(33); // i3blocks exit code 33 marks block urgent
            }
        }
        OutputFormat::Polybar => {
            println!("{}", format_polybar(&widget));
        }
        OutputFormat::I3statusRust => {
            println!(
                "{}",
                json!({
                    "text": widget.text,
                    "state": widget.i3rs_state,
                })
            );
        }
        OutputFormat::I3barJson => {
            println!("{}", make_i3bar_block(&widget));
        }
    }

    ExitCode::SUCCESS
}
