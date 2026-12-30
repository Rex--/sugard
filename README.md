# `sugard` / `sugarbar`

100% pure-Rust Linux BLE glucose & insulin-pump daemon, live terminal dashboard (`sugard`), and Polybar / i3bar status widget (`sugarbar`).

- **Zero C library dependencies:** Talks directly to Linux BlueZ over `/run/dbus/system_bus_socket` via pure-Rust `zbus`, using `RustCrypto` (`p256`, `aes`, `sha2`) for P-256 EC-JPAKE and ECDSA authentication.
- **Two read-only BLE backends (usable alone or concurrently in one daemon):**
  - **Tandem t:slim X2 / Mobi (`--source tandem`, default):** Strictly read-only (enforced via `GattLink` writable characteristic allowlist: `AUTHORIZATION`, `CURRENT_STATUS`, `QUALIFYING_EVENTS`, `HISTORY_LOG` — writes to `CONTROL` or `CONTROL_STREAM` are rejected by construction). Works with **Dexcom G7**, **FreeStyle Libre 3 / 3 Plus**, **Libre 2**, and **Dexcom G6** paired to the pump, and collects live CGM, IOB, basal rate, Control-IQ mode, cartridge insulin, pump battery, exact CGM sensor time remaining (`CGMStatusC`), and full pump `HistoryLog` CGM + bolus backfill.
  - **Dexcom G7 direct (`--source g7`):** Smartphone slot (`0x02`) read-only GATT (`0x4E` live glucose, `0x59` gap-healing backfill, `0x4A`/`0x52` firmware/session info, `0x22` battery, `0x32` calibration bounds) so an insulin pump on the Medical Device slot is never disrupted.
  - **Concurrent multi-source (`--source tandem,g7` or `--source all`):** Shared `AdapterCoordinator` coordinates a single `BluezPairingAgent`, refcounted LE discovery, and serialized `Pair()` across both drivers, with cross-source ±30 s deduplication into one chronological log.
- **Minimal 3NF SQLite storage (WAL mode) in `~/.sugar/`** (override with `SUGAR_DATA_DIR`, `SUGAR_DB`, or explicit flags):
  - `sugar.db` (`0600`, WAL mode, `PRAGMA user_version = 1`) — normalized schema storing `readings`, `boluses`, change-only `pump_telemetry`, `sensor_sessions` (shared wear-session metadata linked via `session_id`), `pump_info`, `fetched_seq_ranges`, `pending_history_gaps`, `active_sources`, `link_status`, and `meta` (freshness epochs, `daemon_pid`, `active_sensor`, `pair_request`). Computed values (`glucose_mmol`, `age_s`, `state_name`, `effective_utc`, `cgm_session_remaining_s`, `cgm_grace_period`, `last_bolus_*`) are derived on read, and `raw_hex` is omitted.
  - `credentials.json` (`0600`) — pairing codes, Tandem `derived_secret`, and G7 `saved_key` kept strictly outside SQLite.
  - `daemon.lock` — exclusive `flock` held for the daemon lifetime (crash-safe liveness detection).
  - `control/` — atomic JSON command queue fallback for `pair` / `--cancel` when the Unix socket isn't used.
  - `certs.json` (`0600`) — Dexcom KEKS certificate bundle (only required for `--source g7`).
  - One-time migration from legacy JSONL/JSON files is provided as a standalone, non-destructive Python script: [scripts/migrate_to_sqlite.py](scripts/migrate_to_sqlite.py).
- **Local Unix-socket JSON-lines IPC** (`$XDG_RUNTIME_DIR/sugard.sock`, fallback `<data-dir>/sugard.sock`): supports `status`, `pair_g7`, `cancel_pair`, `refresh_info`, and streaming `subscribe` events.

![sugard dashboard](docs/dashboard.png)

---

## Workspace Architecture

`sugard` is organized as a Cargo workspace with compiler-enforced boundaries between pure core logic and I/O adapters (see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)):

- **`crates/sugar-domain`** — Pure types, units, clinical ranges, `PumpTelemetryPatch`, O(1) dedup indices (`ReadingIndex`, `BolusIndex`), and gap algorithms (`find_backfill_gap`, Tandem sequence ranges). Zero `tokio`, `zbus`, crypto, or BLE dependencies.
- **`crates/sugar-protocol`** — Pure sans-IO codecs depending only on `sugar-domain`: shared P-256/HMAC crypto, Dexcom G7 packet parsers & KEKS auth, and read-only Tandem framing, EC-JPAKE, and message decoders.
- **`src/` (root `sugard` crate):**
  - `transport/` — `Link` trait, `FakeLink`, `GattLink` (writable characteristic allowlist), and `AdapterCoordinator` (shared `BluezPairingAgent`, refcounted LE discovery hub, serialized `Pair()` gate).
  - `devices/` — `Source` trait, `TandemDriver` + pure `HistoryScheduler`, `G7Driver` + pure `WakeScheduler` & `PairingController`.
  - `store/` — `SugarPaths`, `FileLock` (`flock`), secret-only `CredentialsStore`, and WAL-mode SQLite `SugarDb`.
  - `app/` — `Runtime` (single-writer event loop supervising 1..N sources), `control/` file queue, Unix-socket `ipc` server/client, and extensible `sinks/` (`LinePrinterSink`, `LiveDashboardSink`, `IpcBroadcastSink`, `AlertEngineSink`, `NightscoutSink`, `CompositeSink`).
  - `ui/` — terminal `dashboard` and `bar` widget formatters.

---

## Build, Install & Test

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release

# Install binaries into ~/.local/bin (used by the systemd unit files & Polybar examples)
install -Dm755 target/release/sugard target/release/sugarbar -t ~/.local/bin/
```

Compiled binaries:
- `sugard` — read-only live terminal dashboard (default), device pairing (`pair`), and BLE collector (`--daemon` / `--once`)
- `sugarbar` — ~1 ms Polybar / i3blocks / i3status / i3status-rust / plain status widget

---

## `sugard` Usage

### Read-Only Live Dashboard (default, safe alongside `sugard.service`)

```bash
./target/release/sugard                 # live watch dashboard (mg/dL)
./target/release/sugard --mmol          # live watch dashboard (mmol/L)
./target/release/sugard --snapshot      # render one frame and exit
```

The dashboard adapts automatically to terminal size and active device:
- **Compact popup (`84x16`):** Hero block-art glucose + trend arrow, 5-row Unicode trend graph (`60–300 mg/dL` fixed bounds unless readings exceed them, missed 5-min slots shown as blank gaps, bolus markers on the X-axis: bold cyan `●` manual bolus, bold bright blue `○` Control-IQ auto-bolus), and 24-hour stats + color-matched Time-in-Range bar.
- **Full terminal:** Adds the Recent Readings table and a source-aware bottom status panel:
  - **Tandem mode:** Pump serial/API, IOB + remaining time, cartridge units, battery, active vs. profile basal, Control-IQ state, last bolus, and CGM sensor type + time remaining / grace period.
  - **Direct G7 mode:** Firmware, serial, sensor lifetime/grace, battery voltages/temp/runtime, calibration bounds, and hardware info.

### Tandem t:slim X2 / Mobi Setup

1. On the pump, open **Options → Device Settings → Bluetooth Settings → Pair Device** to display the 6-digit code.
2. Pair once (caches the EC-JPAKE `derived_secret` in `~/.sugar/credentials.json` for fast `<1s` reconnects):
   ```bash
   ./target/release/sugard pair <6_DIGIT_CODE>
   ```
3. Run the headless collector daemon (or use `sugard-tandem.service` below):
   ```bash
   ./target/release/sugard --source tandem --daemon
   ```
   - Subscribes to live `QUALIFYING_EVENTS` for immediate glucose, IOB, basal, and bolus updates, with a 60s safety refresh and 5-minute forward `HistoryLog` catch-up.
   - Quietly backfills the pump's entire stored `HistoryLog` (both CGM readings and completed boluses) atomically into `sugar.db` in resumable chunks in the background without delaying live updates.

### Direct Dexcom G7 Setup & Live Sensor Swap

> **Certificates (`certs.json`):** Only needed for direct G7 mode. Decode a Dexcom KEKS Auto-Config QR image (requires `zbarimg` + Python `cryptography`) or a raw `xdp2:...` payload directly into `~/.sugar/certs.json` (`chmod 600`):
> ```bash
> ./scripts/decode_g7_qr.py /path/to/G7_keks_QR.png
> ```

```bash
# Single reading test
./target/release/sugard --source g7 --code <4_DIGIT_CODE> --once -v

# Headless G7 daemon
./target/release/sugard --source g7 --daemon

# Swap to a new G7 sensor while sugard.service is running (no manual edits/restarts)
./target/release/sugard pair <4_DIGIT_CODE>
./target/release/sugard pair --cancel
```

When `sugard.service` is running, `sugard pair` checks `daemon.lock` and submits the request over the Unix-socket IPC (`$XDG_RUNTIME_DIR/sugard.sock`), falling back to an atomic command file in `~/.sugar/control/` + `SIGHUP`. It excludes the previous sensor's MAC during discovery, removes the old sensor from BlueZ once bonded, and resumes normal 5-minute logging.

### Concurrent Tandem + Direct G7 Mode & Local IPC

Run both backends in a single daemon process (sharing one BlueZ adapter coordinator and deduplicating overlapping live readings):

```bash
./target/release/sugard --source tandem,g7 --daemon
# or equivalently:
./target/release/sugard --source all --daemon
```

Query live status or stream events as JSON lines from the daemon's Unix socket (e.g., with `socat`):

```bash
echo '{"cmd":"status"}' | socat - UNIX-CONNECT:"${XDG_RUNTIME_DIR:-$HOME/.sugar}/sugard.sock"
echo '{"cmd":"subscribe"}' | socat - UNIX-CONNECT:"${XDG_RUNTIME_DIR:-$HOME/.sugar}/sugard.sock"
```

### Key `sugard` Flags

| Flag | Default | Description |
|---|---|---|
| `--source <SPEC>` | `all` | BLE backend(s): `tandem`, `g7`, `tandem,g7`, or `all` |
| `--adapter <PATH>` | `/org/bluez/hci0` | BlueZ adapter D-Bus object path (env: `SUGAR_ADAPTER`) |
| `--daemon` | off | Run headless BLE collector continuously logging to `sugar.db` |
| `--once` | off | Connect over BLE, fetch one snapshot/reading, and exit |
| `--watch` | default | Read-only live dashboard watching `sugar.db` via `PRAGMA data_version` |
| `--snapshot` | off | Print a single dashboard frame from `sugar.db` and exit |
| `--dashboard` | off | Show live terminal dashboard alongside `--daemon` / `--once` |
| `--backfill <VAL>` | `all` | Backfill window: `all`/`max` (full source history: entire pump `HistoryLog` for Tandem, 24h buffer for G7), `0`/`off` to disable, or a duration (`1440`, `24h`, `7d`) |
| `--mgdl` / `--mmol` | `--mgdl` | Display glucose in mg/dL or mmol/L |
| `--code <CODE>` | — | Pairing code (env: `SUGAR_CODE`; optional once cached) |
| `--data-dir <DIR>` | `~/.sugar` | Base data directory for `sugar.db`, `credentials.json`, and `certs.json` (env: `SUGAR_DATA_DIR`) |
| `--db <PATH>` | `<data-dir>/sugar.db` | SQLite database path (env: `SUGAR_DB`) |
| `--certs <PATH>` | `<data-dir>/certs.json` | Dexcom G7 KEKS certs bundle (env: `SUGAR_CERTS`; `--source g7` only) |
| `-v`, `--verbose` | off | Enable debug protocol logging |

### Exporting & Legacy Migration

Export data from `sugar.db` to JSONL or CSV on stdout:

```bash
sugard export --what readings --format jsonl --since 24h
sugard export --what boluses --format csv --since 7d
sugard export --what telemetry --format csv
```

One-time, non-destructive import from legacy `~/.sugar/logs/*.jsonl*` + `devices.json` / `live.json` / `state.json` (stdlib Python 3, leaves legacy files untouched):

```bash
python3 scripts/migrate_to_sqlite.py --dry-run
python3 scripts/migrate_to_sqlite.py
```

---

## `sugarbar` Usage

`sugarbar` opens `~/.sugar/sugar.db` strictly read-only (`SQLITE_OPEN_READ_ONLY`) in WAL mode to read the latest reading, active source, sensor type, and pump IOB in ~1 ms.

### Display Modes (`--show`)

| Command | Example Plain Output | Example Polybar Output |
|---|---|---|
| `sugarbar` (default: `--show all`) | `159 → 1.24u` | `%{F#a6e3a1}159 →%{F-} %{F#89dceb}1.24u%{F-}` |
| `sugarbar --show cgm` | `159 →` | `%{F#a6e3a1}159 →%{F-}` |
| `sugarbar --show iob` | `1.24u` | `%{F#89dceb}1.24u%{F-}` |

In `--show all` mode, IOB is automatically omitted when connected to a direct Dexcom G7 (`active_source = "g7"`) or when no pump IOB is present.

### Colors & Staleness

- **Glucose colors:** `< 70` red `#f38ba8` (urgent + underlined in Polybar), `70–180` green `#a6e3a1`, `181–250` yellow `#f9e2af`, `> 250` magenta `#cba6f7`, warmup blue `#89b4fa`, expired/stopped/wait yellow, failed red.
- **IOB color:** Sky/cyan `#89dceb`.
- **Independent staleness dimming (`#7f849c` grey):**
  - CGM dims after `--stale-minutes` (default **`5.5`** min = 1 missed 5-minute reading + 30s grace).
  - Pump IOB dims after `--iob-stale-minutes` (default **`2.5`** min = 2 missed 60s pump polls + 30s grace, tracked via `iob_updated_utc` so partial reconnects never mask stale IOB).
  - Pass `--stale-minutes 0` (or `--iob-stale-minutes 0`) to disable staleness dimming.

### Key `sugarbar` Flags

| Flag | Default | Description |
|---|---|---|
| `--show <all\|cgm\|iob>` | `all` | Fields to display (CGM + IOB, CGM only, or IOB only) |
| `--format <FMT>` | `plain` | `polybar`, `plain`, `i3blocks`, `i3status-rust`, `i3bar-json` |
| `--mgdl` / `--mmol` | `--mgdl` | Glucose units |
| `--stale-minutes <MIN>` | auto (`1.5` Libre 3+, `5.5` G7) | CGM staleness threshold (`0` disables both CGM & IOB staleness) |
| `--iob-stale-minutes <MIN>` | `2.5` | Pump IOB staleness threshold (`0` disables IOB staleness) |
| `--data-dir <DIR>` | `~/.sugar` | Base data directory for `sugar.db` (env: `SUGAR_DATA_DIR`) |
| `--db <PATH>` | `<data-dir>/sugar.db` | SQLite database path (env: `SUGAR_DB`) |
| `--wrap-i3status` | off | Wrap `i3status` JSON stream and prepend the `sugarbar` block |
| `--i3status-config <PATH>` | — | Optional config passed to `i3status -c` with `--wrap-i3status` |

### Polybar Examples

Combined CGM + IOB module with `84x16` floating `urxvt` popup on click:

```ini
[module/sugar]
type = custom/script
exec = ~/.local/bin/sugarbar --format polybar
interval = 10
click-left = urxvt -name sugardash -title "Sugar Dashboard" -geometry 84x16 -e ~/.local/bin/sugard &
```

Or split into separate CGM and IOB modules:

```ini
[module/sugar-cgm]
type = custom/script
exec = ~/.local/bin/sugarbar --show cgm --format polybar
interval = 10
click-left = urxvt -name sugardash -title "Sugar Dashboard" -geometry 84x16 -e ~/.local/bin/sugard &

[module/sugar-iob]
type = custom/script
exec = ~/.local/bin/sugarbar --show iob --format polybar
interval = 10
```

---

## systemd User Services

Two generic user service units are provided (using `%h/.local/bin/sugard`):

- **`systemd/sugard.service`** — Tandem t:slim X2 / Mobi pump and Direct Dexcom G7 sensor daemon (default)
- **`systemd/sugard-tandem.service`** — Tandem t:slim X2 / Mobi pump daemon (`--source tandem`)
- **`systemd/sugard-dexcom.service`** — Direct Dexcom G7 sensor daemon (`--source g7`)

Enable **one** of them (after installing `sugard` to `~/.local/bin/sugard`):

```bash
mkdir -p ~/.config/systemd/user

# Both Tandem pump and Dexcom sensor (default):
cp systemd/sugard.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now sugard.service
journalctl --user -u sugard.service -f

# Or only Tandem pump:
cp systemd/sugard-tandem.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now sugard-tandem.service
journalctl --user -u sugard-tandem.service -f
```

# Or only Dexcom G7:
cp systemd/sugard-dexcom.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now sugard-dexcom.service
journalctl --user -u sugard-dexcom.service -f
```

## Linux BlueZ Reliability Tip (Direct Dexcom G7)

Dexcom G7 advertises a high Peripheral Preferred Connection Parameter (`0x2A04`, `Latency=40`) that causes BlueZ's kernel `LE Start Encryption` to hit a 7.5s timeout if `bluetoothd` caches it. Disable BlueZ's `gap` plugin via `/etc/systemd/system/bluetooth.service.d/no-gap-ppcp.conf`:

```ini
[Service]
ExecStart=
ExecStart=/usr/lib/bluetooth/bluetoothd --noplugin=gap
```

and set `ConnectionLatency=0` under `[LE]` in `/etc/bluetooth/main.conf`.

---

## Disclaimer

`sugard` and `sugarbar` are independent, strictly read-only open-source monitoring tools and are **not affiliated with, endorsed by, or supported by Tandem Diabetes Care, Dexcom, or Abbott**. This software is provided for informational and personal logging purposes only—it is **not** a medical device and must **not** be relied upon for treatment or dosing decisions. Always verify readings and alerts on your official CGM receiver, insulin pump, or blood glucose meter.

## License

Licensed under the [MIT License](LICENSE).
