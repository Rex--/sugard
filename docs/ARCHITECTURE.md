# `sugard` / `sugarbar` Architecture

> **Status:** Accepted design baseline (no restructuring applied yet).
> **Scope:** Design reference for subsequent, independently shippable refactoring phases.
> **Toolchain:** No MSRV constraint (current toolchain: Rust 1.100; native `async fn` in traits is allowed).

## Goals

1. **Maintainability & testability** — replace the two 700+ line collector loops in `src/bin/sugard.rs` with testable drivers and pure schedulers; decouple device code from file I/O.
2. **Concurrent multi-source daemon** — allow a single `sugard --daemon` process to run **both Tandem pump and direct Dexcom G7 simultaneously** (and make future sources like Libre 3 direct, G6 direct, or Omnipod one new driver each).
3. **Extensible outputs** — plug Nightscout upload, alert rules, a Unix-socket API, etc. into one shared event bus without modifying drivers or storage.
4. **Robustness** — eliminate unlocked `state.json` read-modify-write races, avoid rewriting secrets on every pump event, prevent BlueZ discovery/agent collisions across concurrent sources, and make reconnect/backfill logic explicit and unit-testable.

**Backward-compatibility constraint:** On-disk formats remain backward-compatible. Existing `~/.sugar/state.json`, `glucose.jsonl*`, and `boluses.jsonl*` continue to load cleanly, and `sugarbar` continues to work against them.

---

## Current State Assessment

### Codebase Inventory (≈13k LOC Rust, 27 integration tests passing)

| Module | LOC | Responsibility today |
|---|---|---|
| [`src/bin/sugard.rs`](../src/bin/sugard.rs) | 2444 | CLI, Tandem pairing, **Tandem collector loop** (L439–1169), G7 pairing, watch/live dashboards, **G7 collector loop** (L1660–2416), signal handling, PID/SIGHUP IPC |
| [`src/storage.rs`](../src/storage.rs) | 1269 | Domain structs (`PumpState`, `BolusEvent`, `SensorState`, `PairRequest`, `G7State`), `BackfillMode`, path/env resolution, state I/O, JSONL I/O, rotation, repacking, dedup, G7 time-gap finder, Tandem seq-gap algebra |
| [`src/ble.rs`](../src/ble.rs) | 1290 | Shared BlueZ D-Bus helpers & `BluezPairingAgent`, **plus** G7 scanner, **plus** `read_once_from_device` (reads/writes `state.json`, computes backfill gaps) |
| [`src/tandem/ble.rs`](../src/tandem/ble.rs) | 1431 | Tandem scanner, `TandemSession` (connect, auth, queries, history), domain conversion, **direct `state.json` writes** |
| [`src/protocol.rs`](../src/protocol.rs) | 856 | G7 opcode parsers, the universal reading type `G7GlucoseReading` (also used for Tandem), time/formatting/display helpers |
| [`src/keks.rs`](../src/keks.rs) | 859 | G7 EC-JPAKE + ECDSA auth state machine (pure — keep) |
| `src/tandem/{framing,jpake,messages}.rs` | 1829 | Tandem framing/CRC, EC-JPAKE, message codecs (mostly pure — keep) |
| [`src/dashboard.rs`](../src/dashboard.rs) | 1464 | Terminal dashboard rendering (mostly pure) |
| [`src/bar.rs`](../src/bar.rs) | 478 | Widget formatting, duplicated JSONL tail reader, `i3status` wrapper |

### Strengths to Preserve

- **Sans-IO protocol codecs:** `keks.rs`, `tandem/framing.rs`, `tandem/jpake.rs`, `tandem/messages.rs`, and the G7 packet parsers are pure and tested against real protocol vectors.
- **Strict read-only Tandem discipline:** only interacts with `AUTHORIZATION`, `CURRENT_STATUS`, `QUALIFYING_EVENTS`, and `HISTORY_LOG` — never `CONTROL` or `CONTROL_STREAM`.
- **Atomic file replacement:** temp file + `sync_all` + `rename` for state and log rewrites.
- **Pure rendering core:** `render_dashboard` and `format_widget` are pure functions of their inputs.

### Key Problems

| # | Problem | Evidence | Impact |
|---|---|---|---|
| P1 | **Core runtime lives in the binary.** Both collectors are 700+ line `loop { select! { … } }` blocks using mutable locals and 6-tuples. | `src/bin/sugard.rs:439-1169` (`pending.flush` called 9× with 8 args); `src/bin/sugard.rs:1861-1929` | Zero unit tests on collector logic; every new source duplicates a giant loop. |
| P2 | **Device sessions perform file I/O.** They accept `state_path` and call `update_state` directly. | `src/tandem/ble.rs:592-695, 1177-1237, 1369-1418`; `src/ble.rs:902-946` | Cannot test sessions without the filesystem; ~60-line `PumpState` merge is duplicated twice. |
| P3 | **Unlocked read-modify-write on `state.json`.** Daemon, `sugard pair`, and `pair --cancel` all mutate it concurrently. | `src/storage.rs:765-773` | Lost updates (e.g. a cancel overwritten by a telemetry write). |
| P4 | **`state.json` conflates five data lifetimes:** secrets, config/selection, volatile telemetry, backfill cursors, and IPC (`pair_request`, `daemon_pid`). | `src/storage.rs:166-232, 304-320` | Secrets fsynced on every pump event; ~5 reloads per Tandem connect cycle (`src/bin/sugard.rs:522-583`). |
| P5 | **Exclusive single-source control flow.** One `if cli.source == DataSource::Tandem` branch at startup. | `src/bin/sugard.rs:1740-1742` | Cannot run Tandem and G7 in one daemon; expensive to add new sources. |
| P6 | **Misnamed / stringly typed domain.** `G7GlucoseReading` holds Tandem data too; `source`, `active_source`, and `PairRequest.status` are free-form strings. | `"tandem"` / `"g7"` literals across `sugard.rs`, `tandem/ble.rs`, `bar.rs`, `dashboard.rs` | Typos compile; every module inspects source strings. |
| P7 | **Log store inefficiency & leaking policy.** O(n·m) dedup re-parsing UTC on every comparison; duplicated glucose/bolus logic; rollover deferred via `live_max_bytes = 0`. | `src/storage.rs:953-1012, 1104-1190`; `src/bin/sugard.rs:777-783` | Slow on deep backfills; collectors know storage internals. |
| P8 | **Duplication across G7 and Tandem.** P-256 helpers, BlueZ connect + disconnect-watch, scanners, and JSONL tail readers each exist twice. | `keks.rs:98-154` vs `tandem/jpake.rs:91-134`; `ble.rs:781-833` vs `tandem/ble.rs:335-413`; `bar.rs:58-116` vs `storage.rs` | Divergent bug fixes and duplicated BlueZ quirks. |
| P9 | **Fragile IPC.** `daemon_pid` in state, liveness via `/proc/<pid>/cmdline`, SIGHUP wake-ups, 500 ms polling loop in `pair`. | `src/bin/sugard.rs:208-225, 1283-1336` | PID reuse, stale PIDs after crash, no event subscription for future clients. |
| P10 | **Presentation mixed into domain/protocol.** `format_line` on reading struct, `trend_arrow` in protocol, glucose color thresholds defined separately in `bar` and `dashboard`, `terminal_size()` called inside renderer. | `src/protocol.rs:138-220, 294`; `src/dashboard.rs:770` | Threshold drift; nondeterministic rendering. |
| P11 | **Coarse/swallowed errors.** `BleError::Transport(String)` wraps parse errors; widespread `let _ = update_state(…)`. | throughout | Silent persistence failures; callers cannot branch on error kind. |
| P12 | **Hard-coded constants.** Adapter path (`/org/bluez/hci0`), poll intervals (60s/300s), chunk sizes (128/256/4096), retry caps scattered inline. | `sugard.rs`, `tandem/ble.rs` | Hard to tune, test, or run on multi-adapter hosts. |
| P13 | **Adapter-global BlueZ side effects.** Both scanners independently call `SetDiscoveryFilter`, `StartDiscovery`, `StopDiscovery`, and both flows register/unregister `BluezPairingAgent` at `/org/sugard/agent`. | `src/ble.rs:179-191, 377-378, 527`; `src/tandem/ble.rs:153-154, 275` | Running Tandem and G7 together would clobber discovery filters, stop each other's scans, and collide on the D-Bus agent path. |

### Baseline & Captures Check

- **Baseline verification:** `cargo test` passes 27/27 (`tests/protocol_and_ui.rs`: 13, `tests/tandem_protocol.rs`: 14). `cargo clippy --all-targets` reports ~15 minor warnings (no errors).
- **BLE captures:** No `captures/` directory or `.pcap`/`.btsnoop`/`.cfa`/`.log` capture files were found inside the repository (`git status --short --ignored` shows only `target/`). Paths outside the workspace (`~/.sugar`, `~/captures`) were not present/accessible from the sandbox. Phase 0/3 replay fixtures will start from the existing test vectors unless host captures are provided later.

---

## Target Architecture

### Layered Ports & Adapters

```mermaid
flowchart TD
    subgraph bins["Binaries (thin, < 300 LOC each)"]
        sugard_bin["sugard: CLI -> Config -> app::run"]
        sugarbar_bin["sugarbar: CLI -> widget"]
    end

    subgraph app["app (orchestration)"]
        runtime["Runtime: supervises N Sources, owns Stores, runs Bus & Sinks"]
        control["Control plane: routed commands (pair / cancel / status)"]
        bus["Event bus: broadcast<DomainEvent>"]
    end

    subgraph devices["devices (drivers, zero file I/O)"]
        g7drv["g7::Driver + WakeScheduler + PairingController"]
        tandrv["tandem::Driver + HistoryScheduler"]
        futdrv["future: libre3, g6, omnipod"]
    end

    subgraph protocol["protocol (pure sans-IO codecs)"]
        g7proto["g7: opcodes, parse, keks"]
        tanproto["tandem: framing, messages, jpake, history"]
        crypto["crypto: shared P-256 / ZKP / HKDF"]
    end

    subgraph transport["transport (BlueZ adapter)"]
        coord["AdapterCoordinator: shared PairingAgent + DiscoveryHub + pair gate"]
        link["GattLink (writable-char allowlist) + Link trait / FakeLink"]
    end

    subgraph store["store (persistence adapters)"]
        statestore["StateStore: split files + flock + compat state.json view"]
        logstore["LogStore<T>: indexed O(1) dedup + rollover policy"]
        paths["paths / legacy migration"]
    end

    subgraph domain["domain (pure types & algorithms)"]
        types["GlucoseReading, BolusEvent, PumpTelemetry, SensorInfo, SourceKind"]
        algos["dedup policy, TimeGapFinder, SeqRangeSet, glucose ranges, units"]
    end

    subgraph ui["ui (presentation)"]
        dash["dashboard: render(&DashboardModel)"]
        bar["bar: widget formats"]
        term["term: tty, size, alt screen"]
    end

    subgraph sinks["sinks (outputs)"]
        lineprinter["LinePrinter"]
        livedash["LiveDashboard"]
        ipc["IpcServer (Unix socket, later)"]
        future_sinks["future: Nightscout, Alerts"]
    end

    sugard_bin --> app
    sugarbar_bin --> ui
    sugarbar_bin --> store
    app --> devices
    app --> store
    app --> sinks
    app --> transport
    sinks --> ui
    devices --> protocol
    devices --> transport
    devices --> domain
    protocol --> domain
    store --> domain
    ui --> domain
```

**Dependency rule:** Dependencies point inward toward `domain`.
- `domain` and `protocol` have **zero** dependencies on `tokio`, `zbus`, or the filesystem.
- `devices` never reads or writes files directly.
- `app` is the only layer that knows about all other layers.

### Module Tree (Hybrid Option C: single crate now, crate-ready boundaries)

```text
src/
├── lib.rs
├── domain/
│   ├── reading.rs        # GlucoseReading (pub type G7GlucoseReading alias kept), ReadingOrigin
│   ├── bolus.rs          # BolusEvent, BolusKind
│   ├── pump.rs           # PumpTelemetry + PumpTelemetryPatch::apply()
│   ├── sensor.rs         # SensorInfo, SensorSession, SensorLifecycle enum
│   ├── source.rs         # SourceKind { Tandem, G7, … } with string-compatible serde
│   ├── glucose.rs        # mg/dL <-> mmol, GlucoseRange, TrendArrow
│   ├── dedup.rs          # DedupKey + cross-source ±30s wall-clock dedup policy
│   ├── gaps.rs           # TimeGapFinder (G7), SeqRangeSet (Tandem pending gaps)
│   └── time.rs           # fmt_utc/parse_utc, device-clock -> UTC helpers
├── protocol/
│   ├── crypto.rs         # shared P-256 point/scalar codecs, zkp_hash, hmac/hkdf
│   ├── g7/{opcodes,parse,keks}.rs
│   └── tandem/{framing,messages,jpake,history}.rs
├── transport/
│   └── bluez/
│       ├── mod.rs        # Link trait, LinkSpec, BondPolicy, TransportError
│       ├── coordinator.rs# AdapterCoordinator: shared agent, DiscoveryHub, pair/connect lock
│       ├── link.rs       # GattLink (enforces writable-char allowlist) + disconnect watch
│       ├── agent.rs      # BluezPairingAgent (registered once per adapter)
│       └── props.rs      # D-Bus property helpers
├── devices/
│   ├── mod.rs            # Source trait, SourceEvent, SourceCommand, SourceCtx, SourceError
│   ├── g7/{driver,session,wake,pairing}.rs
│   └── tandem/{driver,session,scheduler,pairing}.rs
├── store/
│   ├── paths.rs          # Paths::resolve(cli/env) — SUGAR_DATA_DIR, legacy migration
│   ├── state.rs          # StateStore (credentials.json, devices.json, live.json, compat state.json)
│   ├── log.rs            # LogStore<T: LogRecord> (hash index, append/rewrite/rotate/repack/tail)
│   └── lock.rs           # flock helpers, daemon.lock liveness
├── app/
│   ├── config.rs         # Config, BackfillMode, Vec<SourceKind>, per-source tuning
│   ├── runtime.rs        # supervises 1..N Source tasks, owns Stores, fans out DomainEvent
│   ├── control.rs        # ControlChannel trait, file-based control/ impl (+ socket later)
│   └── sinks/{line_printer,live_dashboard,ipc}.rs
├── ui/
│   ├── term.rs           # tty detection, terminal_size, AltScreenGuard, sync output
│   ├── dashboard/{model,render,graph,stats}.rs
│   └── bar/{widget,formats,i3status}.rs
└── bin/{sugard,sugarbar}.rs
```

Each top-level module maps 1:1 to a future workspace crate if a split is later warranted (`sugar-domain`, `sugar-protocol`, `sugar-bluez`, `sugar-g7`, `sugar-tandem`, `sugar-store`, `sugard`, `sugarbar`).

---

## Core Abstractions

### 1. Event Vocabulary (`SourceEvent` & `DomainEvent`)

Drivers emit `SourceEvent`s over an `mpsc` channel to `app::Runtime`. The runtime is the **single writer** to `StateStore` and `LogStore`, then broadcasts `DomainEvent`s to all sinks.

```rust
pub enum SourceEvent {
    Readings {
        source: SourceKind,
        items: Vec<GlucoseReading>,
        origin: ReadingOrigin,          // Live | Backfill | PumpHistory
    },
    Boluses {
        source: SourceKind,
        items: Vec<BolusEvent>,
    },
    PumpTelemetry(PumpTelemetryPatch),  // single canonical merge path
    SensorInfo {
        source: SourceKind,
        address: String,
        patch: SensorInfoPatch,
    },
    Credentials(CredentialUpdate),      // routed to credentials.json (0600)
    HistoryCursor(HistoryCursorUpdate), // last_seq / earliest_seq / pending gaps
    Link {
        source: SourceKind,
        status: LinkStatus,             // Scanning | Connecting | Authenticating | Streaming | Sleeping { until }
    },
    Pairing {
        source: SourceKind,
        progress: PairingProgress,      // Scanning | Connecting | Bonded | Failed | Cancelled
    },
}
```

### 2. `Source` Trait (native `async fn`)

```rust
pub trait Source: Send + 'static {
    fn kind(&self) -> SourceKind;

    async fn run(
        self,
        ctx: SourceCtx,                         // initial credentials, cursors, dedup snapshot, adapter coordinator
        events: mpsc::Sender<SourceEvent>,
        commands: mpsc::Receiver<SourceCommand>,// Pair | CancelPair | RefreshInfo | Reconnect
        shutdown: CancellationToken,
    ) -> Result<(), SourceError>;
}
```

- **Tandem driver:** explicit state machine `Scanning → Connecting → Authenticating → Snapshot → Streaming`. Inside `Streaming`, a pure **`HistoryScheduler`** decides the next action from `(now, cursors, pending_gaps, backfill_mode)` with priority:
  1. Live `QUALIFYING_EVENTS`
  2. 60 s safety snapshot refresh
  3. 5 min forward `HistoryLog` catch-up
  4. Pending gap fill (newest first)
  5. Deep backward backfill
- **Dexcom G7 driver:** explicit state machine `Idle { sleep_until } → DirectConnect | Scan → Session → Idle`. Pure helpers:
  - **`WakeScheduler`** — 300 s cadence minus 45 s lead based on reading age.
  - **`PairingController`** — owns pair / cancel / restore-previous-sensor state cleanly.

### 3. Concurrent Multi-Source Coordination (`AdapterCoordinator`)

Supporting **Tandem and direct G7 simultaneously** in one daemon introduces shared BlueZ adapter state that must be coordinated instead of owned per driver:

```mermaid
flowchart LR
    T["tandem::Driver"] -->|scan sub / pair lease| C["AdapterCoordinator (per adapter, e.g. hci0)"]
    G["g7::Driver"] -->|scan sub / direct connect| C
    C --> A["Single BluezPairingAgent (/org/sugard/agent)"]
    C --> D["DiscoveryHub (refcounted Start/StopDiscovery + unioned matcher)"]
    C --> L["Pair/Connect serialization gate"]
```

- **Single `BluezPairingAgent`:** Registered once by `app::Runtime` on startup, unregistered once on shutdown. Drivers never call `RegisterAgent`.
- **`DiscoveryHub`:** Refcounts active discovery requests across drivers. Calls `StartDiscovery` when the first subscriber joins (using a broad or unioned filter rather than letting one driver clobber the other's `SetDiscoveryFilter`), broadcasts matching `Device1` discoveries via per-subscriber predicates (`is_tandem_adv` / `is_dexcom_adv`), and calls `StopDiscovery` only when the last subscriber drops.
- **Direct Accept-List coexistence:** G7 prefers direct `Device1.Connect()` for bonded sensors to avoid the 227 ms `StopDiscovery` blind gap (`src/ble.rs:5`). Coordinating `Pair()` / `Connect()` through the `AdapterCoordinator` lets G7's brief 5-minute wake-up window preempt background discovery pauses cleanly when needed, and prevents concurrent `Device1.Pair()` calls from fighting over the adapter.
- **Source selection & CLI:** `--source` accepts one or more sources (e.g. `--source tandem` default for compatibility, `--source g7`, `--source tandem,g7`, or `--source all`).
- **Command routing:** `SourceCommand` targets a specific `SourceKind`:
  - 6-digit code or `--pump` routes to `SourceKind::Tandem`.
  - 4-digit code routes to `SourceKind::G7`.
  - `--cancel` cancels on the specified source (or whichever source has an active pairing request).
- **Cross-source deduplication & provenance:** Both sources can report the same G7 reading seconds apart with different `sensor_address`es and clock epochs (sensor uptime vs. Tandem Jan-1-2008 epoch). `domain::dedup` preserves the existing ±30 s wall-clock + matching glucose (or matching non-glucose state code) rule so `glucose.jsonl` records it once without duplicates.
- **Multi-source UI model:** `DashboardModel` stores `pump: Option<PumpTelemetry>`, `sensor: Option<SensorInfo>`, `active_sources: BTreeSet<SourceKind>`, and `link_statuses: BTreeMap<SourceKind, LinkStatus>`. When both Tandem and G7 are active, the dashboard can display pump telemetry alongside direct G7 hardware telemetry instead of hiding one behind an exclusive `is_pump_mode` branch.

### 4. Read-Only Safety at the Type Level (`GattLink`)

```rust
pub struct LinkSpec {
    pub required: &'static [&'static str],
    pub writable: &'static [&'static str],
    pub bond: BondPolicy,
}
```

`GattLink::write(uuid, data)` checks `spec.writable` and returns `TransportError::WriteDenied` for any unlisted characteristic. Tandem's `LinkSpec.writable` contains **only** `AUTHORIZATION`, `CURRENT_STATUS`, `QUALIFYING_EVENTS`, and `HISTORY_LOG` — writing to `CONTROL` or `CONTROL_STREAM` is structurally impossible.

A thin `Link` trait wraps `GattLink`, allowing driver and session tests to inject a **`FakeLink`** that replays recorded notification sequences.

### 5. Persistence (`StateStore` & `LogStore<T>`)

- **Single writer:** Inside the daemon, only `app::Runtime` mutates stores. External CLI commands (`sugard pair`, `--cancel`) send commands via the control plane rather than editing state files.
- **Split-by-volatility layout (S2, backward-compatible):**
  - `credentials.json` (`0600`) — pump `derived_secret`, `pairing_code`, G7 `saved_key`/`code`. Written only when auth state changes.
  - `devices.json` — `active_sources`, sensor metadata, Tandem history cursors, `pending_history_gaps`, unfillable G7 gaps.
  - `live.json` — volatile telemetry (`PumpTelemetry`, per-source `LinkStatus`, `updated_utc`). Debounced writes; no per-event fsync of secrets.
  - `control/` — atomic command files (Phase 6) for pair/cancel when not using the socket.
  - `daemon.lock` — exclusive `flock` held for daemon lifetime (replaces `daemon_pid` + `/proc/<pid>/cmdline`).
  - **Compatibility `state.json`:** On first run, `StateStore` migrates from existing `state.json` (and legacy `g7_state.json`). For at least one release, it also writes a merged compatible `state.json` view (setting `active_source` to `"tandem"` if active with pump data, else `"g7"`). `sugarbar` reads `live.json` and falls back to `state.json`.
  - **`flock` guard:** All cross-process state updates acquire an advisory lock, preventing lost updates during migration or direct CLI operations.
- **`LogStore<T: LogRecord>`:** Single generic implementation for both glucose and boluses:
  - In-memory hash index (`(sensor, seq)` + 30 s wall-clock buckets) for O(1) dedup instead of O(n·m).
  - Explicit rollover hold guard replacing `live_max_bytes = 0`:
    ```rust
    let _hold = glucose_log.hold_rollover(); // released when deep backfill completes
    ```
  - Shared `tail()` used by `sugarbar` (replacing its duplicate reader in `src/bar.rs`).

### 6. Sinks (Outputs)

```rust
pub trait Sink: Send {
    async fn handle(&mut self, event: &DomainEvent) -> anyhow::Result<()>;
}
```

- Built-in sinks replacing scattered `println!` and `SharedDashState` glue: `LinePrinter`, `LiveDashboard`.
- Future sinks plug directly into `broadcast<DomainEvent>`: `IpcServer` (Unix socket), `NightscoutUploader`, `AlertEngine`.

```mermaid
sequenceDiagram
    participant T as tandem::Driver
    participant G as g7::Driver
    participant R as app::Runtime
    participant S as StateStore / LogStore
    participant B as Event bus
    participant K as Sinks

    T->>R: SourceEvent::Readings (pump)
    G->>R: SourceEvent::Readings (live)
    R->>S: LogStore::append (indexed cross-source dedup)
    S-->>R: newly inserted readings only
    R->>B: DomainEvent::NewReadings
    B->>K: fan-out (LinePrinter, LiveDashboard, IPC, …)
    T->>R: SourceEvent::PumpTelemetry(patch)
    R->>S: StateStore::apply (coalesced live.json)
    R->>B: DomainEvent::PumpUpdated
```

---

## Architecture Decision Records (ADRs)

### ADR-0001: Hybrid Crate Layout (Option C)
- **Decision:** Keep a single crate with strictly layered modules (`domain`, `protocol`, `transport`, `devices`, `store`, `app`, `ui`) mapped 1:1 to potential future crates. Split into a Cargo workspace only after boundaries stabilize (optional Phase 7).
- **Trade-off:** Lower refactoring overhead now vs. compiler-enforced dependency boundaries later. Use `pub(crate)` discipline and optional Cargo features (`default = ["daemon"]`) in the interim to keep `sugarbar` light.

### ADR-0002: Two-Stage IPC & Control Plane (Option 2 → Option 3)
- **Decision:**
  - **Stage 1 (Phase 6):** Formalized file-based control plane. Single daemon writer; atomic command files in `~/.sugar/control/` woken by `SIGHUP`/poll; daemon liveness via exclusive `flock` on `~/.sugar/daemon.lock`; telemetry published via `live.json`.
  - **Stage 2 (Phase 7 / optional):** Add a Unix domain socket (`$XDG_RUNTIME_DIR/sugard.sock`, JSON-lines) implementing `ControlChannel` + an `IpcServer` sink for push `subscribe`, `status`, `pair`, and `cancel`. Files remain the durable log.
- **Rejected for now:** D-Bus session service (`org.sugard.Daemon1`) adds session-bus requirement for headless/SSH hosts; can be added later as another `ControlChannel` adapter if needed.

### ADR-0003: Split State Files with Compatibility View (S2)
- **Decision:** Split `state.json` into `credentials.json` (`0600`), `devices.json`, and `live.json`, while migrating from legacy `state.json`/`g7_state.json` and continuing to emit a merged compatible `state.json` view for one release.
- **Rationale:** Stops rewriting secrets on every pump event, reduces fsync/write amplification, shrinks corruption blast radius, and keeps older `sugarbar`/scripts working.

### ADR-0004: Concurrent Multi-Source Daemon with Shared `AdapterCoordinator`
- **Decision:** Model active sources as a set (`BTreeSet<SourceKind>`) rather than a single `active_source`, supervise 1..N `Source` tasks inside `app::Runtime`, and route all BlueZ adapter-global operations (`BluezPairingAgent`, `StartDiscovery`/`StopDiscovery`, `SetDiscoveryFilter`, `Pair()`) through a shared `AdapterCoordinator`.
- **Rationale:** Enables running Tandem pump and direct Dexcom G7 simultaneously without D-Bus agent collisions, clobbered discovery filters, or lost updates.

### ADR-0005: Type-Level Read-Only GATT Allowlist
- **Decision:** Every `GattLink` requires a `LinkSpec` declaring `writable` characteristic UUIDs; writes to any other UUID fail before touching D-Bus.
- **Rationale:** Enforces Tandem's strictly read-only contract by construction rather than by convention.

### ADR-0006: No MSRV Constraint
- **Decision:** Target current stable Rust (1.100+); use native `async fn` in traits without `async-trait` boilerplate.

---

## Migration Roadmap

Each phase is **behavior-preserving**, independently shippable, and must keep `cargo test` and `cargo clippy --all-targets -- -D warnings` green.

```mermaid
flowchart LR
    P0["P0: Safety net"] --> P1["P1: Domain & shared crypto"]
    P1 --> P2["P2: Persistence boundary"]
    P2 --> P3["P3: Unified BlueZ + AdapterCoordinator"]
    P3 --> P4["P4: Drivers & pure schedulers"]
    P4 --> P5["P5: Multi-source Runtime & Sinks"]
    P5 --> P6["P6: Control plane & lockfile"]
    P6 --> P7["P7 (opt): Socket IPC, workspace split, new adapters"]
```

| Phase | Scope | Resolves | Risk |
|---|---|---|---|
| **P0: Safety net** | Golden dashboard & `sugarbar` frame fixtures (G7 + Tandem); JSONL write/rotate/repack fixtures; `state.json` round-trip & `g7_state.json` migration fixtures. Fix existing ~15 clippy warnings. Add CI (`fmt`, `clippy -D warnings`, `test`). | — | Very low |
| **P1: Domain & crypto** | Introduce `domain/`. Rename `G7GlucoseReading` → `GlucoseReading` (keep `pub type` alias & identical serde field names). Add `SourceKind`, `ReadingOrigin`, `PairStatus` enums with string-compatible serde. Move units/ranges/trend into `domain::glucose` (shared by `bar` and `dashboard`). Extract `protocol::crypto` to deduplicate P-256 helpers. Move `BackfillMode` to config. | P6, P8 (crypto), P10 | Low |
| **P2: Persistence boundary** | Implement `StateStore` with `flock`, split S2 files + compat `state.json` view, and `PumpTelemetryPatch::apply`. Change G7/Tandem sessions to **return** patches/credential updates instead of writing files. Implement `LogStore<T>` with O(1) hash index and `hold_rollover()`. Port `sugarbar` to `LogStore::tail` (with `live.json` → `state.json` fallback). | P2, P3, P4, P7, P8 (readers), P11 | Medium |
| **P3: Unified BlueZ transport** | Implement `transport::bluez::{AdapterCoordinator, GattLink, LinkSpec, BluezPairingAgent}` with refcounted `DiscoveryHub` and writable-char allowlist. Port G7 and Tandem sessions onto `GattLink`. Make adapter path configurable. Add `Link` trait + `FakeLink`. | P8 (BLE), P12, P13 | Medium (hardware) |
| **P4: Drivers & schedulers** | Move both collector loops out of `src/bin/sugard.rs` into `devices::{tandem,g7}::Driver` implementing `Source`. Extract pure `HistoryScheduler`, `WakeScheduler`, and `PairingController` with fake-clock unit tests. Introduce typed `SourceError`. | P1, P5, P11 | Medium-high |
| **P5: Multi-source Runtime & Sinks** | Build `app::Runtime` supervising 1..N `Source` tasks (`--source tandem,g7` / `--source all`), single-writer store updates, `broadcast<DomainEvent>`, `CancellationToken` shutdown. Implement `LinePrinter` and `LiveDashboard` sinks. Extend `DashboardModel` for combined Tandem + G7 display. Shrink `src/bin/sugard.rs` to < 300 LOC. | P1, P5, P10 | Medium |
| **P6: Control plane** | Replace `daemon_pid` + `/proc` checks with `daemon.lock` (`flock`). Move `pair`/`--cancel` to atomic `~/.sugar/control/` files routed per `SourceKind`. | P3, P9 | Low-medium |
| **P7: Optional expansions** | Unix-socket JSON-lines `IpcServer` + `ControlChannel`; Cargo workspace split along existing module seams; new adapters (Nightscout uploader, alert engine, Libre 3 / G6 / Omnipod driver). | Goals 2 & 3 | Low |

---

## Verification Strategy

### Automated (every phase)
- Existing 27 integration tests remain green (`cargo test`).
- `cargo clippy --all-targets -- -D warnings` (once P0 clears baseline warnings).
- Per-phase additions:
  - **P0:** Golden dashboard/bar snapshots and state/JSONL round-trip fixtures.
  - **P2:** Randomized equivalence test comparing `LogStore` indexed dedup vs. legacy `is_duplicate_reading`; multi-thread/process `StateStore` concurrency test (zero lost updates); S2 migration & compat `state.json` test.
  - **P3:** `GattLink` allowlist denial test; `AdapterCoordinator` unit tests (concurrent Tandem + G7 scan subscriptions, `StopDiscovery` deferred until last subscriber exits, single agent registration); `FakeLink` protocol replay tests.
  - **P4:** Pure scheduler unit tests with fake clock (`HistoryScheduler` priority, gap retry, backfill cutoff, rollover hold; `WakeScheduler` sleep math; `PairingController` cancel/restore).
  - **P5:** Multi-source `app::Runtime` test running scripted fake Tandem + fake G7 `Source`s concurrently, asserting cross-source dedup, combined `active_sources`, and sink event fan-out.

### Manual (hardware phases P3–P6)
- **Tandem only:** `sugard pair <6-digit>`, `sugard --daemon` ≥ 1 h (live QE, 60 s refresh, forward sync, deep backfill + repack, out-of-range reconnect).
- **G7 only:** `sugard --source g7 --daemon` across ≥ 3 wake-ups; live sensor swap (`sugard pair <4-digit>`) and `--cancel`.
- **Concurrent mode (P5+):** `sugard --source tandem,g7 --daemon` across ≥ 3 G7 wake-ups — verify zero BlueZ agent/discovery conflicts, single deduplicated row per 5-min reading in `glucose.jsonl`, and combined telemetry in dashboard / `sugarbar`.
- **Backward compatibility:** Run new `sugarbar` and `sugard --snapshot` against an unmodified copy of an old `~/.sugar` directory.
