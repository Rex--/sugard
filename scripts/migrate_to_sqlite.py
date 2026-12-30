#!/usr/bin/env python3
"""One-time, idempotent migration from legacy sugard JSONL/JSON files to ~/.sugar/sugar.db.

Uses only the Python standard library. Never modifies or deletes legacy source files.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

SCHEMA_VERSION = 1

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sensor_sessions (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    sensor_type      TEXT,
    sensor_address   TEXT,
    name             TEXT,
    code             TEXT,
    started_epoch_s  INTEGER,
    duration_s       INTEGER,
    ended_epoch_s    INTEGER,
    state            TEXT,
    hw_meta_json     TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_addr_start
    ON sensor_sessions (UPPER(sensor_address), started_epoch_s)
    WHERE sensor_address IS NOT NULL AND started_epoch_s IS NOT NULL;

CREATE TABLE IF NOT EXISTS readings (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id        INTEGER REFERENCES sensor_sessions(id),
    epoch_s           INTEGER NOT NULL,
    received_epoch_s  INTEGER,
    reading_ts_s      INTEGER,
    sequence          INTEGER,
    glucose_mgdl      INTEGER,
    state_code        INTEGER NOT NULL DEFAULT 6,
    trend_mgdl_min    REAL,
    trend_arrow       TEXT,
    predicted_mgdl    INTEGER,
    source            TEXT    NOT NULL,
    is_backfill       INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_readings_epoch
    ON readings (epoch_s DESC, reading_ts_s DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_readings_session_seq
    ON readings (session_id, sequence)
    WHERE session_id IS NOT NULL AND sequence IS NOT NULL;

CREATE TABLE IF NOT EXISTS boluses (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch_s   INTEGER NOT NULL,
    bolus_id  INTEGER NOT NULL DEFAULT 0,
    units     REAL    NOT NULL,
    is_auto   INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_boluses_epoch
    ON boluses (epoch_s DESC);
CREATE INDEX IF NOT EXISTS idx_boluses_id_epoch
    ON boluses (bolus_id, epoch_s);

CREATE TABLE IF NOT EXISTS pump_telemetry (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch_s                 INTEGER NOT NULL,
    session_id              INTEGER REFERENCES sensor_sessions(id),
    battery_pct             INTEGER,
    charging                INTEGER,
    iob_units               REAL,
    iob_time_remaining_s    INTEGER,
    remaining_insulin_units INTEGER,
    current_basal_rate      REAL,
    profile_basal_rate      REAL,
    control_iq_mode         TEXT,
    ap_control_state        TEXT
);

CREATE INDEX IF NOT EXISTS idx_pump_telemetry_epoch
    ON pump_telemetry (epoch_s DESC);

CREATE TABLE IF NOT EXISTS pump_info (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    address     TEXT,
    name        TEXT,
    api_version TEXT,
    serial_num  INTEGER,
    pump_rev    TEXT
);

CREATE TABLE IF NOT EXISTS fetched_seq_ranges (
    lo INTEGER NOT NULL,
    hi INTEGER NOT NULL,
    PRIMARY KEY (lo, hi)
);

CREATE TABLE IF NOT EXISTS pending_history_gaps (
    lo INTEGER NOT NULL,
    hi INTEGER NOT NULL,
    PRIMARY KEY (lo, hi)
);

CREATE TABLE IF NOT EXISTS link_status (
    source  TEXT    PRIMARY KEY,
    status  TEXT    NOT NULL,
    epoch_s INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS active_sources (
    source TEXT PRIMARY KEY
);
"""


def parse_epoch(raw: str | None) -> int | None:
    if not raw:
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def trend_arrow_for_rate(rate: float | None) -> str:
    if rate is None:
        return "?"
    if rate >= 3.0:
        return "↑↑"
    if rate >= 2.0:
        return "↑"
    if rate >= 1.0:
        return "↗"
    if rate > -1.0:
        return "→"
    if rate > -2.0:
        return "↘"
    if rate > -3.0:
        return "↓"
    return "↓↓"


def normalize_source(raw: str | None) -> tuple[str, int]:
    val = (raw or "").strip().lower()
    if val in ("live", "g7", "g7_live", ""):
        return ("g7", 0)
    if val in ("backfill", "g7_backfill"):
        return ("g7", 1)
    if val in ("pump", "tandem", "tandem_live"):
        return ("tandem", 0)
    if val in ("pump_history", "tandem_history", "tandem_backfill"):
        return ("tandem", 1)
    return (val, 0)


def merge_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    items = sorted((lo, hi) for lo, hi in ranges if lo <= hi)
    out: list[tuple[int, int]] = []
    for lo, hi in items:
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def subtract_ranges(
    lo: int, hi: int, gaps: Iterable[tuple[int, int]]
) -> list[tuple[int, int]]:
    if lo > hi:
        return []
    cur = [(lo, hi)]
    for glo, ghi in merge_ranges(gaps):
        nxt: list[tuple[int, int]] = []
        for s, e in cur:
            if ghi < s or glo > e:
                nxt.append((s, e))
            else:
                if s < glo:
                    nxt.append((s, glo - 1))
                if ghi < e:
                    nxt.append((ghi + 1, e))
        cur = nxt
    return cur


def rotated_files_oldest_first(base: Path) -> list[Path]:
    if not base.parent.exists():
        return []
    pat = re.compile(rf"^{re.escape(base.name)}\.(\d+)$")
    numbered: list[tuple[int, Path]] = []
    for entry in base.parent.iterdir():
        m = pat.match(entry.name)
        if m and entry.is_file():
            numbered.append((int(m.group(1)), entry))
    numbered.sort(key=lambda pair: pair[0], reverse=True)
    files = [p for _, p in numbered]
    if base.exists():
        files.append(base)
    return files


def read_json(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as err:
        print(f"Warning: could not read {path}: {err}")
        return {}


def ensure_session(
    cur: sqlite3.Cursor,
    sensor_type: str | None,
    sensor_address: str | None,
    started_epoch_s: int | None = None,
    duration_s: int | None = None,
    state: str | None = None,
    name: str | None = None,
    code: str | None = None,
    hw_meta_json: str | None = None,
) -> int:
    addr = sensor_address.strip().upper() if sensor_address else None
    row = None
    if addr and started_epoch_s is not None:
        row = cur.execute(
            "SELECT id FROM sensor_sessions WHERE UPPER(sensor_address) = ? AND started_epoch_s = ? LIMIT 1",
            (addr, started_epoch_s),
        ).fetchone()
    elif addr:
        row = cur.execute(
            """SELECT id FROM sensor_sessions WHERE UPPER(sensor_address) = ?
               ORDER BY CASE WHEN ended_epoch_s IS NULL THEN 0 ELSE 1 END,
                        COALESCE(started_epoch_s, 0) DESC, id DESC
               LIMIT 1""",
            (addr,),
        ).fetchone()
    elif started_epoch_s is not None:
        row = cur.execute(
            "SELECT id FROM sensor_sessions WHERE started_epoch_s = ? LIMIT 1",
            (started_epoch_s,),
        ).fetchone()

    if row:
        sid = row[0]
        cur.execute(
            """UPDATE sensor_sessions
               SET sensor_type = COALESCE(?, sensor_type),
                   name = COALESCE(?, name),
                   code = COALESCE(?, code),
                   started_epoch_s = COALESCE(started_epoch_s, ?),
                   duration_s = COALESCE(?, duration_s),
                   state = COALESCE(?, state),
                   hw_meta_json = COALESCE(?, hw_meta_json)
               WHERE id = ?""",
            (sensor_type, name, code, started_epoch_s, duration_s, state, hw_meta_json, sid),
        )
        return sid

    if addr and started_epoch_s is not None:
        cur.execute(
            """UPDATE sensor_sessions SET ended_epoch_s = ?
               WHERE UPPER(sensor_address) = ? AND ended_epoch_s IS NULL
                 AND COALESCE(started_epoch_s, 0) < ?""",
            (started_epoch_s, addr, started_epoch_s),
        )

    cur.execute(
        """INSERT INTO sensor_sessions
           (sensor_type, sensor_address, name, code, started_epoch_s, duration_s, state, hw_meta_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (sensor_type, addr, name, code, started_epoch_s, duration_s, state, hw_meta_json),
    )
    return cur.lastrowid


def migrate(data_dir: Path, db_path: Path, dry_run: bool) -> None:
    devices = read_json(data_dir / "devices.json")
    live = read_json(data_dir / "live.json")
    legacy_state = read_json(data_dir / "state.json")
    pump_live = live.get("pump") or legacy_state.get("pump") or {}

    glucose_files = rotated_files_oldest_first(data_dir / "logs" / "glucose.jsonl")
    bolus_files = rotated_files_oldest_first(data_dir / "logs" / "boluses.jsonl")

    print(f"Data dir:      {data_dir}")
    print(f"Target DB:     {db_path}")
    print(f"Glucose files: {[f.name for f in glucose_files]}")
    print(f"Bolus files:   {[f.name for f in bolus_files]}")

    if dry_run:
        g_lines = sum(
            1
            for f in glucose_files
            for line in f.read_text(errors="replace").splitlines()
            if line.strip()
        )
        b_lines = sum(
            1
            for f in bolus_files
            for line in f.read_text(errors="replace").splitlines()
            if line.strip()
        )
        print(f"Dry run: would scan {g_lines} glucose rows, {b_lines} bolus rows.")
        print(f"Pending gaps: {devices.get('pending_history_gaps') or pump_live.get('pending_history_gaps') or []}")
        return

    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA foreign_keys = ON")

    ver = conn.execute("PRAGMA user_version").fetchone()[0]
    if ver == 0:
        conn.executescript(SCHEMA_SQL)
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    elif ver != SCHEMA_VERSION:
        raise SystemExit(f"Unsupported schema version {ver} (expected {SCHEMA_VERSION})")

    cur = conn.cursor()
    cur.execute("BEGIN IMMEDIATE")

    # 1. Active sources & metadata
    active_sources = set(devices.get("active_sources") or []) | set(live.get("active_sources") or [])
    if not active_sources and legacy_state.get("active_source"):
        active_sources.add(legacy_state["active_source"])
    for src in sorted(active_sources):
        cur.execute("INSERT OR IGNORE INTO active_sources (source) VALUES (?)", (src,))

    active_sensor = devices.get("active_sensor") or legacy_state.get("active_sensor")
    if active_sensor:
        cur.execute(
            "INSERT INTO meta (key, value) VALUES ('active_sensor', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (active_sensor.upper(),),
        )

    # 2. Direct G7 sensors -> sensor_sessions
    sensors_map = devices.get("sensors") or legacy_state.get("sensors") or {}
    for addr, meta in sensors_map.items():
        clean = {k: v for k, v in meta.items() if k not in ("code", "saved_key")}
        ensure_session(
            cur,
            sensor_type="Dexcom G7",
            sensor_address=addr,
            name=meta.get("name"),
            code=meta.get("code"),
            hw_meta_json=json.dumps(clean),
        )

    # 3. Pump info & pump CGM session
    pump_addr = devices.get("pump_address") or pump_live.get("address")
    pump_name = devices.get("pump_name") or pump_live.get("name")
    pump_api = devices.get("api_version") or pump_live.get("api_version")
    pump_sn = devices.get("serial_num") or pump_live.get("serial_num")
    pump_rev = devices.get("pump_rev") or pump_live.get("pump_rev")
    if any(v is not None for v in (pump_addr, pump_name, pump_api, pump_sn, pump_rev)):
        cur.execute(
            """INSERT INTO pump_info (id, address, name, api_version, serial_num, pump_rev)
               VALUES (1, ?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                 address = excluded.address,
                 name = excluded.name,
                 api_version = excluded.api_version,
                 serial_num = excluded.serial_num,
                 pump_rev = excluded.pump_rev""",
            (pump_addr, pump_name, pump_api, pump_sn, pump_rev),
        )

    pump_session_id = None
    started_e = parse_epoch(pump_live.get("sensor_started_utc"))
    if pump_addr or started_e is not None or pump_live.get("cgm_sensor_type"):
        pump_session_id = ensure_session(
            cur,
            sensor_type=pump_live.get("cgm_sensor_type"),
            sensor_address=pump_addr,
            started_epoch_s=started_e,
            duration_s=pump_live.get("cgm_session_duration_s"),
            state=pump_live.get("cgm_session_state"),
        )

    # 4. Initial pump telemetry row + freshness meta
    if pump_live:
        tel_epoch = parse_epoch(pump_live.get("updated_utc")) or int(datetime.now(timezone.utc).timestamp())
        cur.execute(
            "INSERT INTO meta (key, value) VALUES ('pump_updated_epoch_s', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(tel_epoch),),
        )
        iob_e = parse_epoch(pump_live.get("iob_updated_utc"))
        if iob_e is not None:
            cur.execute(
                "INSERT INTO meta (key, value) VALUES ('iob_updated_epoch_s', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(iob_e),),
            )
        cgm_e = parse_epoch(pump_live.get("cgm_status_updated_utc"))
        if cgm_e is not None:
            cur.execute(
                "INSERT INTO meta (key, value) VALUES ('cgm_status_updated_epoch_s', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(cgm_e),),
            )
        tel_vals = (
            pump_session_id,
            pump_live.get("battery_pct"),
            None if pump_live.get("charging") is None else int(bool(pump_live["charging"])),
            pump_live.get("iob_units"),
            pump_live.get("iob_time_remaining_s"),
            pump_live.get("remaining_insulin_units"),
            pump_live.get("current_basal_rate"),
            pump_live.get("profile_basal_rate"),
            pump_live.get("control_iq_mode"),
            pump_live.get("ap_control_state"),
        )
        latest_tel = cur.execute(
            """SELECT session_id, battery_pct, charging, iob_units, iob_time_remaining_s,
                      remaining_insulin_units, current_basal_rate, profile_basal_rate,
                      control_iq_mode, ap_control_state
               FROM pump_telemetry ORDER BY id DESC LIMIT 1"""
        ).fetchone()
        if latest_tel != tel_vals:
            cur.execute(
                """INSERT INTO pump_telemetry (
                    epoch_s, session_id, battery_pct, charging, iob_units, iob_time_remaining_s,
                    remaining_insulin_units, current_basal_rate, profile_basal_rate,
                    control_iq_mode, ap_control_state
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (tel_epoch, *tel_vals),
            )

    # 5. History sequence ranges & pending gaps
    raw_gaps = devices.get("pending_history_gaps") or pump_live.get("pending_history_gaps") or []
    pending_gaps = merge_ranges((int(g[0]), int(g[1])) for g in raw_gaps if len(g) == 2)
    cur.execute("DELETE FROM pending_history_gaps")
    for lo, hi in pending_gaps:
        cur.execute("INSERT INTO pending_history_gaps (lo, hi) VALUES (?, ?)", (lo, hi))

    earliest_seq = devices.get("earliest_history_seq")
    if earliest_seq is None:
        earliest_seq = pump_live.get("earliest_history_seq")
    last_seq = devices.get("last_history_seq")
    if last_seq is None:
        last_seq = pump_live.get("last_history_seq")
    if earliest_seq is not None and last_seq is not None and int(earliest_seq) <= int(last_seq):
        seeded = subtract_ranges(int(earliest_seq), int(last_seq), pending_gaps)
        existing_fetched = [
            (r[0], r[1]) for r in cur.execute("SELECT lo, hi FROM fetched_seq_ranges").fetchall()
        ]
        merged_fetched = merge_ranges(existing_fetched + seeded)
        cur.execute("DELETE FROM fetched_seq_ranges")
        for lo, hi in merged_fetched:
            cur.execute("INSERT INTO fetched_seq_ranges (lo, hi) VALUES (?, ?)", (lo, hi))

    # 6. Import readings with exact dedup matching Rust SugarDb
    session_cache: dict[str, int] = {}
    r_added = 0
    r_skipped = 0
    for fpath in glucose_files:
        with fpath.open(errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    r_skipped += 1
                    continue
                eff_utc = r.get("reading_utc") or r.get("received_utc")
                epoch_s = parse_epoch(eff_utc)
                if epoch_s is None:
                    r_skipped += 1
                    continue
                recv_epoch = parse_epoch(r.get("received_utc"))
                recv_col = recv_epoch if recv_epoch is not None and recv_epoch != epoch_s else None
                mgdl = r.get("glucose_mgdl")
                state_code = int(r.get("state_code", 6))
                src, is_bf = normalize_source(r.get("source"))
                addr = (r.get("sensor_address") or "").strip().upper() or None
                seq = r.get("sequence")
                rts = r.get("reading_ts_s")

                # Cross-source ±30s dedup
                dup = cur.execute(
                    """SELECT 1 FROM readings
                       WHERE epoch_s BETWEEN ? AND ?
                         AND (
                           (? IS NOT NULL AND glucose_mgdl = ?)
                           OR (? IS NULL AND glucose_mgdl IS NULL AND state_code = ?)
                         )
                       LIMIT 1""",
                    (epoch_s - 30, epoch_s + 30, mgdl, mgdl, mgdl, state_code),
                ).fetchone()
                if dup:
                    r_skipped += 1
                    continue

                sid = None
                if addr:
                    sid = session_cache.get(addr)
                    if sid is None:
                        sid = ensure_session(
                            cur,
                            sensor_type="Dexcom G7" if src == "g7" else None,
                            sensor_address=addr,
                        )
                        session_cache[addr] = sid

                if sid is not None and seq is not None:
                    if cur.execute(
                        "SELECT 1 FROM readings WHERE session_id = ? AND sequence = ? LIMIT 1",
                        (sid, int(seq)),
                    ).fetchone():
                        r_skipped += 1
                        continue

                if sid is not None and rts is not None:
                    if cur.execute(
                        "SELECT 1 FROM readings WHERE session_id = ? AND reading_ts_s BETWEEN ? AND ? LIMIT 1",
                        (sid, max(0, int(rts) - 30), int(rts) + 30),
                    ).fetchone():
                        r_skipped += 1
                        continue

                trend = r.get("trend_mgdl_min")
                if trend is not None:
                    trend = float(trend)
                    if trend <= -3276.0 or trend >= 3276.0:
                        trend = None
                arrow = r.get("trend_arrow") or ""
                derived = trend_arrow_for_rate(trend)
                stored_arrow = None if (not arrow or arrow == derived) else arrow

                cur.execute(
                    """INSERT INTO readings (
                        session_id, epoch_s, received_epoch_s, reading_ts_s, sequence,
                        glucose_mgdl, state_code, trend_mgdl_min, trend_arrow, predicted_mgdl,
                        source, is_backfill
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        sid,
                        epoch_s,
                        recv_col,
                        int(rts) if rts is not None else None,
                        int(seq) if seq is not None else None,
                        int(mgdl) if mgdl is not None else None,
                        state_code,
                        float(trend) if trend is not None else None,
                        stored_arrow,
                        int(r["predicted_mgdl"]) if r.get("predicted_mgdl") is not None else None,
                        src,
                        is_bf,
                    ),
                )
                r_added += 1

    # 7. Import boluses
    b_added = 0
    b_skipped = 0
    for fpath in bolus_files:
        with fpath.open(errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    b = json.loads(line)
                except json.JSONDecodeError:
                    b_skipped += 1
                    continue
                units = float(b.get("units") or 0.0)
                epoch_s = parse_epoch(b.get("timestamp_utc"))
                if units <= 0.0 or epoch_s is None:
                    b_skipped += 1
                    continue
                bid = int(b.get("bolus_id") or 0)
                if bid > 0 and cur.execute(
                    "SELECT 1 FROM boluses WHERE bolus_id = ? AND epoch_s BETWEEN ? AND ? LIMIT 1",
                    (bid, epoch_s - 3600, epoch_s + 3600),
                ).fetchone():
                    b_skipped += 1
                    continue
                if cur.execute(
                    "SELECT 1 FROM boluses WHERE epoch_s BETWEEN ? AND ? AND ABS(units - ?) < 0.01 LIMIT 1",
                    (epoch_s - 30, epoch_s + 30, units),
                ).fetchone():
                    b_skipped += 1
                    continue
                cur.execute(
                    "INSERT INTO boluses (epoch_s, bolus_id, units, is_auto) VALUES (?, ?, ?, ?)",
                    (epoch_s, bid, units, int(bool(b.get("is_auto_bolus")))),
                )
                b_added += 1

    conn.commit()
    conn.close()
    os.chmod(db_path, 0o600)

    print(f"Imported readings: {r_added} added, {r_skipped} skipped")
    print(f"Imported boluses:  {b_added} added, {b_skipped} skipped")
    print(f"Pending gaps:      {pending_gaps}")
    if earliest_seq is not None and last_seq is not None:
        print(f"Seeded seq range:  {earliest_seq}..={last_seq} (minus pending gaps)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Migrate legacy sugard JSONL/JSON data into SQLite.")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path(os.environ.get("SUGAR_DATA_DIR", Path.home() / ".sugar")),
        help="Source ~/.sugar directory (default: $SUGAR_DATA_DIR or ~/.sugar)",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="Destination SQLite path (default: <data-dir>/sugar.db)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Inspect files without writing sugar.db")
    args = parser.parse_args()
    db_path = args.db or (args.data_dir / "sugar.db")
    migrate(args.data_dir, db_path, args.dry_run)


if __name__ == "__main__":
    main()
