//! Comprehensive unit & integration tests porting all test vectors from Python `test_g7.py`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use chrono::{TimeZone, Utc};
use p256::ecdsa::{signature::Verifier, Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rand_core::{OsRng, RngCore};
use tempfile::TempDir;

use sugard::bar::{
    format_polybar, format_widget, make_i3bar_block, read_latest_reading, COLOR_HIGH, COLOR_INFO,
    COLOR_LOW, COLOR_OK, COLOR_STALE, DEFAULT_STALE_MINUTES,
};
use sugard::dashboard::{
    build_time_grid, compute_24h_stats, format_live_frame, format_live_frame_sized,
    next_reading_countdown, render_big_arrow, render_big_number, render_dashboard, sparkline_rows,
    DashboardMeta, DashboardOptions, CHART_MIN_HIGH, CHART_MIN_LOW,
};
use sugard::keks::{
    aes_challenge_hash, sign_ecdsa_challenge, KeksCertBundle, KeksSession, KeksState, ALICE_ID,
    BOB_ID,
};
use sugard::protocol::{
    build_backfill_request, parse_backfill_stream, parse_backfill_summary_59, parse_battery_22,
    parse_calibration_bounds_32, parse_glucose_4e, parse_version_4a, parse_version_ext_52,
    G7GlucoseReading,
};
use sugard::storage::{
    default_data_dir, default_jsonl_path, find_backfill_gap, is_duplicate_reading,
    load_jsonl_readings, logged_timestamps_for_sensor, merge_and_write_jsonl, resolve_saved_sensor,
    rotate_jsonl_if_needed, update_state, G7State, PairRequest, SensorState, DEFAULT_LOG_BACKUPS,
    DEFAULT_LOG_MAX_BYTES, MAX_MEMORY_READINGS,
};

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for nc in chars.by_ref() {
                if nc.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn test_ecjpake_two_party_key_agreement() {
    let mut client = KeksSession::with_ids("1234", None, None, false, ALICE_ID, BOB_ID);
    let mut sensor = KeksSession::with_ids("1234", None, None, false, BOB_ID, ALICE_ID);

    let s_r1 = sensor.make_round1_packet().to_bytes();
    let s_r2 = sensor.make_round2_packet().to_bytes();

    client.on_connected();
    let (cmd, extra) = client.next_action().unwrap().unwrap();
    assert_eq!(cmd.as_deref(), Some(&[0x0a, 0x00][..]));
    assert!(extra.is_none());

    // Sensor replies Round 1 in 20-byte chunks
    for (i, chunk) in s_r1.chunks(20).enumerate() {
        let done = client.received_extra_data(chunk);
        assert_eq!(done, (i + 1) * 20 >= s_r1.len());
    }

    // Client sends Round 1 packet + 0x0a 0x01; feed client's actual wire packet into sensor
    let (cmd, c_r1) = client.next_action().unwrap().unwrap();
    assert_eq!(cmd.as_deref(), Some(&[0x0a, 0x01][..]));
    let c_r1 = c_r1.unwrap();
    assert_eq!(c_r1.len(), 160);
    sensor.state = KeksState::Round1;
    assert!(sensor.received_extra_data(&c_r1));

    // Sensor replies Round 2
    assert!(client.received_extra_data(&s_r2));

    // Client sends Round 2 packet + 0x0a 0x02; feed into sensor
    let (cmd, c_r2) = client.next_action().unwrap().unwrap();
    assert_eq!(cmd.as_deref(), Some(&[0x0a, 0x02][..]));
    let c_r2 = c_r2.unwrap();
    assert_eq!(c_r2.len(), 160);
    sensor.state = KeksState::Round2;
    assert!(sensor.received_extra_data(&c_r2));

    // Round 3 exchange
    let s_r3 = sensor.make_round3_packet().to_bytes();
    assert!(client.received_extra_data(&s_r3));

    let (cmd, c_r3) = client.next_action().unwrap().unwrap();
    let cmd = cmd.unwrap();
    assert_eq!(cmd[0], 0x02);
    assert_eq!(cmd.len(), 10);
    assert_eq!(cmd[9], 0x02); // Smartphone slot
    let c_r3 = c_r3.unwrap();
    sensor.state = KeksState::Round3;
    assert!(sensor.received_extra_data(&c_r3));

    // Both sides must derive the exact same 16-byte shared key
    let c_key = client.get_short_shared_key();
    let s_key = sensor.get_short_shared_key();
    assert_eq!(c_key, s_key);

    // Simulate AuthChallengeRx from sensor and verify client accepts it
    let mut sensor_chal = [0u8; 8];
    OsRng.fill_bytes(&mut sensor_chal);
    let sensor_hash = aes_challenge_hash(&s_key, &client.last_token.unwrap()).unwrap();
    let mut auth_rx = vec![0x03];
    auth_rx.extend_from_slice(&sensor_hash);
    auth_rx.extend_from_slice(&sensor_chal);
    assert!(client.received_auth_response(&auth_rx).unwrap());

    let (chal_cmd, extra) = client.next_action().unwrap().unwrap();
    assert!(extra.is_none());
    let chal_cmd = chal_cmd.unwrap();
    assert_eq!(chal_cmd[0], 0x04);
    assert_eq!(
        &chal_cmd[1..9],
        &aes_challenge_hash(&s_key, &sensor_chal).unwrap()
    );
}

#[test]
fn test_certs_json_ecdsa_challenge_signature() {
    // Generate an ephemeral P-256 keypair in-memory and round-trip through certs.json
    let generated = SigningKey::random(&mut OsRng);
    let pkcs8_der = generated.to_pkcs8_der().unwrap();
    let uncompressed_pub = generated.verifying_key().to_encoded_point(false);

    let tmp = TempDir::new().unwrap();
    let certs_path = tmp.path().join("certs.json");
    let json = serde_json::json!({
        "keks_p1": hex::encode(b"mock-intermediate-ca-der"),
        "keks_p2": hex::encode(uncompressed_pub.as_bytes()),
        "keks_p3": hex::encode(pkcs8_der.as_bytes()),
    });
    fs::write(&certs_path, serde_json::to_string_pretty(&json).unwrap()).unwrap();

    let bundle = KeksCertBundle::from_json_file(&certs_path).unwrap();

    let mut chal = vec![0x0c, 0x00];
    chal.extend(0u8..16u8);
    let sig64 = sign_ecdsa_challenge(&bundle.part_c, &chal).unwrap();
    assert_eq!(sig64.len(), 64);

    let signing_key = SigningKey::from_pkcs8_der(&bundle.part_c).unwrap();
    let verifying_key = signing_key.verifying_key();
    let sig = Signature::from_slice(&sig64).unwrap();
    verifying_key.verify(&chal[2..18], &sig).unwrap();

    let pub_bytes = verifying_key.to_encoded_point(false);
    assert_eq!(pub_bytes.as_bytes().len(), 65);
    assert!(
        bundle
            .part_b
            .windows(pub_bytes.as_bytes().len())
            .any(|w| w == pub_bytes.as_bytes()),
        "keks_p3 public key must match keks_p2 SPKI"
    );
}

#[test]
fn test_parse_real_g7_glucose_packet() {
    let raw = hex::decode("4e003b250000220000010600800006fe76000f").unwrap();
    let r = parse_glucose_4e(&raw, None).unwrap();
    assert_eq!(r.glucose_mgdl, Some(128));
    assert!((r.glucose_mmol.unwrap() - 7.10).abs() < 0.01);
    assert_eq!(r.sequence, Some(34));
    assert_eq!(r.timestamp_s, 9531);
    assert_eq!(r.age_s, 6);
    assert!(!r.display_only);
    assert_eq!(r.state_code, 0x06);
    assert_eq!(r.state_name, "OK");
    assert_eq!(r.trend_mgdl_min, Some(-0.2));
    assert_eq!(r.predicted_mgdl, Some(118));
    assert_eq!(r.info, 0x0F);
}

#[test]
fn test_bonded_reconnect_uses_smartphone_slot_and_skips_jpake() {
    let mut key = [0u8; 16];
    for (i, b) in key.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut client = KeksSession::new("1234", None, Some(key), true);
    client.on_connected();
    let (cmd, extra) = client.next_action().unwrap().unwrap();
    assert!(extra.is_none());
    let cmd = cmd.unwrap();
    assert_eq!(cmd.len(), 10);
    assert_eq!(cmd[0], 0x02);
    assert_eq!(cmd[9], 0x02);

    let mut chal = [0u8; 8];
    OsRng.fill_bytes(&mut chal);
    let mut auth_rx = vec![0x03];
    auth_rx.extend_from_slice(&aes_challenge_hash(&key, &client.last_token.unwrap()).unwrap());
    auth_rx.extend_from_slice(&chal);
    assert!(client.received_auth_response(&auth_rx).unwrap());

    let (cmd, extra) = client.next_action().unwrap().unwrap();
    assert!(extra.is_none());
    let mut expected_reply = vec![0x04];
    expected_reply.extend_from_slice(&aes_challenge_hash(&key, &chal).unwrap());
    assert_eq!(cmd.unwrap(), expected_reply);

    assert!(client.received_auth_response(&[0x05, 0x01, 0x01]).unwrap());
    assert!(client.next_action().unwrap().is_none());
    assert!(client.ready_for_data);
}

#[test]
fn test_parse_backfill_version_battery_and_cal_bounds() {
    let req = build_backfill_request(1000, 2800);
    assert_eq!(req.len(), 9);
    assert_eq!(req[0], 0x59);

    let bf_summary =
        parse_backfill_summary_59(&hex::decode("5900003f000000ab933802e2960200ea9d0200").unwrap())
            .unwrap();
    assert_eq!(bf_summary.status, 0);
    assert_eq!(bf_summary.result_name, "Success");
    assert_eq!(bf_summary.buffer_length, 63);
    assert_eq!(bf_summary.first_sequence, 0x0238);

    let act = Utc.with_ymd_and_hms(2026, 12, 15, 0, 0, 0).unwrap();
    let recs = parse_backfill_stream(
        &hex::decode("45a100009600060ffc").unwrap(),
        act,
        Some(100),
        None,
    );
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].glucose_mgdl, Some(150));
    assert_eq!(recs[0].state_code, 0x06);
    assert_eq!(recs[0].trend_mgdl_min, Some(-0.4));
    assert!(!recs[0].display_only);
    assert_eq!(recs[0].sequence, Some(100));
    assert_eq!(recs[0].source, "backfill");

    let ver = parse_version_4a(
        &hex::decode("4a0020c068522a34000030454141443499bb8c00").unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(ver.firmware_version, "32.192.104.82");
    assert_eq!(ver.sw_number, 0x0000342A);
    assert_eq!(ver.silicon_version, 0x41414530);

    let ext =
        parse_version_ext_52(&hex::decode("5200c0d70d00540602010404ff0c00").unwrap(), None)
            .unwrap();
    assert_eq!(ext.session_length_s, 907200);
    assert_eq!(ext.warmup_length_s, 1620);
    assert_eq!(ext.max_lifetime_days, 12);

    let cal = parse_calibration_bounds_32(
        &hex::decode("3200014d000000aa00344d0200030102754e0200").unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(cal.session_number, 1);
    assert_eq!(cal.last_bg_mgdl, 170);
    assert_eq!(cal.processing_status, "Complete (High)");
    assert!(cal.calibrations_permitted);
    assert_eq!(cal.last_bg_display, "Phone");

    let bat = parse_battery_22(&hex::decode("22003b012e01041f").unwrap(), None).unwrap();
    assert_eq!(bat.voltage_a, 315);
    assert_eq!(bat.voltage_b, 302);
    assert_eq!(bat.runtime_days, 4);
    assert_eq!(bat.temperature_c, 31);

    let bat13 =
        parse_battery_22(&hex::decode("220020010701031c0000000001").unwrap(), None).unwrap();
    assert_eq!(bat13.voltage_a, 288);
    assert_eq!(bat13.voltage_b, 263);
    assert_eq!(bat13.runtime_days, 3);
    assert_eq!(bat13.temperature_c, 28);
    assert!(bat13.resistance.is_none());
    assert!(bat13.format_line().contains("2.88V"));
    assert!(bat13.format_line().contains("2.63V"));
}

#[test]
fn test_code_only_resolution_dedup_and_dashboard() {
    let mut sensors = BTreeMap::new();
    sensors.insert(
        "11:22:33:44:55:66".to_string(),
        SensorState {
            name: Some("DXCM01".into()),
            code: Some("1234".into()),
            updated_utc: Some("2026-12-18T16:59:00Z".into()),
            ..Default::default()
        },
    );
    let state = G7State {
        sensors,
        ..Default::default()
    };

    assert_eq!(
        resolve_saved_sensor(&state, Some("1234"), None, None),
        (
            Some("1234".into()),
            Some("DXCM01".into()),
            Some("11:22:33:44:55:66".into())
        )
    );
    assert_eq!(
        resolve_saved_sensor(&state, Some("9999"), None, None),
        (Some("9999".into()), None, None)
    );

    let mut legacy_sensors = BTreeMap::new();
    legacy_sensors.insert(
        "11:22:33:44:55:66".to_string(),
        SensorState {
            name: Some("DXCM01".into()),
            ..Default::default()
        },
    );
    let legacy_state = G7State {
        sensors: legacy_sensors,
        ..Default::default()
    };
    assert_eq!(
        resolve_saved_sensor(&legacy_state, Some("1234"), None, None),
        (
            Some("1234".into()),
            Some("DXCM01".into()),
            Some("11:22:33:44:55:66".into())
        )
    );

    // Deduplication & JSONL merge
    let r1 = parse_glucose_4e(
        &hex::decode("4e003e130500570400010d009c000602be000f").unwrap(),
        None,
    )
    .unwrap();
    let r2 = parse_glucose_4e(
        &hex::decode("4e0065140500580400010800a6000607c8000f").unwrap(),
        None,
    )
    .unwrap();
    let tmp = TempDir::new().unwrap();
    let jp = tmp.path().join("glucose.jsonl");
    let m1 = merge_and_write_jsonl(
        Some(&jp),
        &[],
        &[r1.clone(), r2.clone()],
        DEFAULT_LOG_MAX_BYTES,
        DEFAULT_LOG_BACKUPS,
    )
    .unwrap();
    assert_eq!(m1.len(), 2);
    let m2 = merge_and_write_jsonl(
        Some(&jp),
        &m1,
        &[r2],
        DEFAULT_LOG_MAX_BYTES,
        DEFAULT_LOG_BACKUPS,
    )
    .unwrap();
    assert_eq!(m2.len(), 2);
    assert_eq!(fs::read_to_string(&jp).unwrap().lines().count(), 2);

    // Dashboard rendering
    let full_sensor = SensorState {
        name: Some("DXCM01".into()),
        code: Some("1234".into()),
        version: Some(
            parse_version_4a(
                &hex::decode("4a0020c068522a34000030454141443499bb8c00").unwrap(),
                None,
            )
            .unwrap(),
        ),
        version_ext: Some(
            parse_version_ext_52(&hex::decode("5200c0d70d00540602010404ff0c00").unwrap(), None)
                .unwrap(),
        ),
        battery: Some(parse_battery_22(&hex::decode("22003b012e01041f").unwrap(), None).unwrap()),
        calibration: Some(
            parse_calibration_bounds_32(
                &hex::decode("3200014d000000aa00344d0200030102754e0200").unwrap(),
                None,
            )
            .unwrap(),
        ),
        ..Default::default()
    };
    let full_meta = DashboardMeta::from_state(
        Some(full_sensor),
        Some("DXCM01".into()),
        Some("11:22:33:44:55:66".into()),
        Some("1234".into()),
    );

    let dash = render_dashboard(
        &m2,
        &full_meta,
        &DashboardOptions {
            status_line: Some("Ready"),
            now: None,
            use_color: false,
            use_mmol: false,
            cols: Some(80),
            rows: Some(30),
            boluses: &[],
        },
    );
    assert!(dash.contains("DXCM01"));
    assert!(dash.contains("mg/dL"));
    assert!(dash.contains(&render_big_number("166")[0]));
    assert!(dash.contains(render_big_arrow("→")[1]));
    assert!(!dash.contains("mmol/L"));
    assert!(dash.contains("Complete (High)"));
    assert!(dash.contains("3.15V"));
    assert!(dash.contains("Next:"));

    let dash_mmol = render_dashboard(
        &m2,
        &full_meta,
        &DashboardOptions {
            status_line: Some("Ready"),
            now: None,
            use_color: false,
            use_mmol: true,
            cols: Some(80),
            rows: Some(30),
            boluses: &[],
        },
    );
    assert!(dash_mmol.contains("mmol/L"));
    assert!(dash_mmol.contains(&render_big_number("9.2")[0]));
    assert!(!dash_mmol.contains("mg/dL"));

    // Countdown & flicker-free frame wrapping
    let t0 = Utc.with_ymd_and_hms(2026, 12, 18, 17, 23, 51).unwrap();
    assert_eq!(
        next_reading_countdown(
            Some(t0),
            Utc.with_ymd_and_hms(2026, 12, 18, 17, 25, 0).unwrap(),
            300
        ),
        "3m 51s"
    );
    assert_eq!(
        next_reading_countdown(
            Some(t0),
            Utc.with_ymd_and_hms(2026, 12, 18, 17, 29, 0).unwrap(),
            300
        ),
        "due now"
    );
    assert_eq!(
        next_reading_countdown(
            Some(t0),
            Utc.with_ymd_and_hms(2026, 12, 18, 17, 30, 51).unwrap(),
            300
        ),
        "~3m 00s"
    );
    let live = format_live_frame(&dash);
    assert!(!live.contains("\x1b[2J"));
    assert!(live.contains("\x1b[1;1H"));
    assert!(live.contains("\x1b[?2026h"));

    // Exact-height frame omits clear_below (\x1b[J) so last row border is never erased
    let exact_rows = dash.lines().count();
    let live_exact = format_live_frame_sized(&dash, Some(exact_rows));
    assert!(!live_exact.contains("\x1b[J"));
    let live_taller = format_live_frame_sized(&dash, Some(exact_rows + 2));
    assert!(live_taller.contains("\x1b[J"));

    // Exact visible width across terminal widths, colors, and units
    for target_w in [60usize, 80, 140] {
        for col_mode in [false, true] {
            for mmol_mode in [false, true] {
                let d = render_dashboard(
                    &m2,
                    &full_meta,
                    &DashboardOptions {
                        status_line: Some("Ready"),
                        now: None,
                        use_color: col_mode,
                        use_mmol: mmol_mode,
                        cols: Some(target_w),
                        rows: Some(35),
                        boluses: &[],
                    },
                );
                for line in d.lines() {
                    let visible = strip_ansi(line);
                    assert_eq!(
                        visible.chars().count(),
                        target_w,
                        "width mismatch (w={target_w} color={col_mode} mmol={mmol_mode}): {visible}"
                    );
                }
            }
        }
    }

    // Y-axis defaults to 60-300 and expands only outside range
    let (_, ylo, yhi, _) = sparkline_rows(
        &[Some(110), Some(140), Some(210)],
        10,
        5,
        false,
        CHART_MIN_LOW,
        CHART_MIN_HIGH,
    );
    assert_eq!((ylo, yhi), (60, 300));
    let (_, ylo2, yhi2, _) = sparkline_rows(
        &[Some(52), Some(140), Some(345)],
        10,
        5,
        false,
        CHART_MIN_LOW,
        CHART_MIN_HIGH,
    );
    assert_eq!((ylo2, yhi2), (52, 345));

    // Missed 5-minute slots render as blank columns (both interior & trailing)
    let mk_rec = |utc: &str, bg: u16| G7GlucoseReading {
        reading_utc: Some(utc.into()),
        glucose_mgdl: Some(bg),
        received_utc: utc.into(),
        ..serde_json::from_str("{}").unwrap()
    };
    let gapped = vec![
        mk_rec("2026-12-18T18:00:00Z", 120),
        mk_rec("2026-12-18T18:15:00Z", 150),
    ];
    let (grid, _) = build_time_grid(&gapped, 20, 300, None, 30);
    assert_eq!(grid, vec![Some(120), None, None, Some(150)]);
    let (chart_rows, _, _, _) =
        sparkline_rows(&grid, 20, 5, false, CHART_MIN_LOW, CHART_MIN_HIGH);
    for row in &chart_rows {
        let chars: Vec<char> = row.chars().collect();
        assert_eq!(&chars[1..3], &[' ', ' ']);
    }
    let bottom_chars: Vec<char> = chart_rows.last().unwrap().chars().collect();
    assert_ne!(bottom_chars[0], ' ');
    assert_ne!(bottom_chars[3], ' ');

    let now_late = Utc.with_ymd_and_hms(2026, 12, 18, 18, 26, 0).unwrap();
    let (grid_late, _) = build_time_grid(&gapped, 20, 300, Some(now_late), 30);
    assert_eq!(
        grid_late,
        vec![Some(120), None, None, Some(150), None, None]
    );

    let now_fresh = Utc.with_ymd_and_hms(2026, 12, 18, 18, 20, 15).unwrap();
    let (grid_fresh, _) = build_time_grid(&gapped, 20, 300, Some(now_fresh), 30);
    assert_eq!(grid_fresh, vec![Some(120), None, None, Some(150)]);

    // Height-adaptive section toggles + read-only status omission
    let d_tiny = render_dashboard(
        &m2,
        &full_meta,
        &DashboardOptions {
            status_line: Some("Ready"),
            now: None,
            use_color: false,
            use_mmol: false,
            cols: Some(80),
            rows: Some(6),
            boluses: &[],
        },
    );
    assert!(d_tiny.lines().count() <= 6);
    assert!(!d_tiny.contains("TREND"));
    assert!(!d_tiny.contains("RECENT READINGS"));

    let d_med = render_dashboard(
        &m2,
        &full_meta,
        &DashboardOptions {
            status_line: Some("Ready"),
            now: None,
            use_color: false,
            use_mmol: false,
            cols: Some(80),
            rows: Some(16),
            boluses: &[],
        },
    );
    assert!(d_med.lines().count() <= 16);
    assert!(d_med.contains("TREND"));
    assert!(d_med.contains("24H STATS"));
    assert!(!d_med.contains("Status:"));
    assert!(!d_med.contains("RECENT READINGS"));
    assert!(!d_med.contains("BATTERY:"));

    let d_mid = render_dashboard(
        &m2,
        &full_meta,
        &DashboardOptions {
            status_line: Some("Ready"),
            now: None,
            use_color: false,
            use_mmol: false,
            cols: Some(80),
            rows: Some(22),
            boluses: &[],
        },
    );
    assert!(d_mid.lines().count() <= 22);
    assert!(d_mid.contains("TREND"));
    assert!(d_mid.contains("RECENT READINGS"));
    assert!(!d_mid.contains("BATTERY:"));
    assert!(!d_mid.contains("Status:"));

    let d_full = render_dashboard(
        &m2,
        &full_meta,
        &DashboardOptions {
            status_line: Some("Ready"),
            now: None,
            use_color: false,
            use_mmol: false,
            cols: Some(80),
            rows: Some(30),
            boluses: &[],
        },
    );
    assert!(d_full.lines().count() <= 30);
    assert!(d_full.contains("TREND"));
    assert!(d_full.contains("24H STATS"));
    assert!(d_full.contains("24H RANGE"));
    assert!(d_full.contains("RECENT READINGS"));
    assert!(d_full.contains("BATTERY:"));
    assert!(d_full.contains("Status:"));

    let d_ro = render_dashboard(
        &m2,
        &full_meta,
        &DashboardOptions {
            status_line: None,
            now: None,
            use_color: false,
            use_mmol: false,
            cols: Some(80),
            rows: Some(35),
            boluses: &[],
        },
    );
    assert!(d_ro.contains("BATTERY:"));
    assert!(!d_ro.contains("Status:"));
}

#[test]
fn test_bar_widget_formats_staleness_and_gap_finder() {
    let now = Utc.with_ymd_and_hms(2026, 12, 18, 18, 55, 0).unwrap();
    let rec_ok = G7GlucoseReading {
        reading_utc: Some("2026-12-18T18:52:00Z".into()),
        received_utc: "2026-12-18T18:52:00Z".into(),
        reading_ts_s: Some(340000),
        glucose_mgdl: Some(142),
        glucose_mmol: Some(7.88),
        trend_arrow: "→".into(),
        ..serde_json::from_str("{}").unwrap()
    };
    let w_ok = format_widget(Some(&rec_ok), Some(now), DEFAULT_STALE_MINUTES, false);
    assert_eq!(w_ok.text, "142 →");
    assert_eq!(w_ok.color, COLOR_OK);
    assert!(!w_ok.urgent);
    assert_eq!(w_ok.i3rs_state, "Good");
    assert_eq!(format_polybar(&w_ok), format!("%{{F{COLOR_OK}}}142 →%{{F-}}"));

    let mut rec_low = rec_ok.clone();
    rec_low.glucose_mgdl = Some(64);
    rec_low.trend_arrow = "↘".into();
    let w_low = format_widget(Some(&rec_low), Some(now), DEFAULT_STALE_MINUTES, false);
    assert_eq!(w_low.text, "64 ↘");
    assert_eq!(w_low.color, COLOR_LOW);
    assert!(w_low.urgent);
    assert_eq!(make_i3bar_block(&w_low)["urgent"], serde_json::json!(true));
    assert!(format_polybar(&w_low).contains("%{+u}64 ↘%{-u}"));

    let mut rec_hi = rec_ok.clone();
    rec_hi.glucose_mgdl = Some(215);
    rec_hi.glucose_mmol = Some(11.93);
    rec_hi.trend_arrow = "↗".into();
    let w_hi = format_widget(Some(&rec_hi), Some(now), DEFAULT_STALE_MINUTES, true);
    assert_eq!(w_hi.text, "11.9 ↗");
    assert_eq!(w_hi.color, COLOR_HIGH);

    // Within 5m + 30s grace window (5m 15s old) -> still fresh
    let mut rec_grace = rec_ok.clone();
    rec_grace.reading_utc = Some("2026-12-18T18:49:45Z".into());
    let w_grace = format_widget(Some(&rec_grace), Some(now), DEFAULT_STALE_MINUTES, false);
    assert!(!w_grace.stale);
    assert_eq!(w_grace.color, COLOR_OK);

    // Missed 1 reading (> 5m 30s old, e.g. 5m 31s) -> dimmed stale gray immediately
    let mut rec_missed_one = rec_ok.clone();
    rec_missed_one.reading_utc = Some("2026-12-18T18:49:29Z".into());
    let w_missed_one = format_widget(Some(&rec_missed_one), Some(now), DEFAULT_STALE_MINUTES, false);
    assert!(w_missed_one.stale);
    assert_eq!(w_missed_one.color, COLOR_STALE);

    let mut rec_stale = rec_ok.clone();
    rec_stale.reading_utc = Some("2026-12-18T18:30:00Z".into());
    let w_stale = format_widget(Some(&rec_stale), Some(now), 15.0, false);
    assert_eq!(w_stale.color, COLOR_STALE);
    assert!(w_stale.stale);

    let tmp = TempDir::new().unwrap();
    let p = tmp.path().join("glucose.jsonl");
    assert!(read_latest_reading(&p, 128).is_none());
    let content = format!(
        "{}\n{}\n",
        serde_json::to_string(&rec_ok).unwrap(),
        serde_json::to_string(&rec_stale).unwrap()
    );
    fs::write(&p, content).unwrap();
    let latest = read_latest_reading(&p, 128).unwrap();
    assert_eq!(latest.reading_utc.as_deref(), Some("2026-12-18T18:52:00Z"));

    // Gap detector finds interior holes and chunks leading history to 6h
    let pts = vec![348793, 349093, 358693, 358993, 359293];
    let empty_skip = HashSet::new();
    let gap = find_backfill_gap(&pts, 359533 - 1440 * 60, 359533, 360 * 60, &empty_skip);
    assert_eq!(gap, Some((349093 + 60, 358693 - 60)));

    let mut skip = HashSet::new();
    skip.insert(gap.unwrap());
    let lead_gap = find_backfill_gap(&pts, 359533 - 1440 * 60, 359533, 360 * 60, &skip);
    assert_eq!(lead_gap, Some((348793 - 60 - 360 * 60, 348793 - 60)));
}

#[test]
fn test_jsonl_log_rolling_and_continuity() {
    let r1 = parse_glucose_4e(
        &hex::decode("4e003e130500570400010d009c000602be000f").unwrap(),
        None,
    )
    .unwrap();
    let r2 = parse_glucose_4e(
        &hex::decode("4e0065140500580400010800a6000607c8000f").unwrap(),
        None,
    )
    .unwrap();
    let r3 = parse_glucose_4e(
        &hex::decode("4e00421a05005d0400010900a70006ffa7000f").unwrap(),
        None,
    )
    .unwrap();

    let tmp = TempDir::new().unwrap();
    let jp = tmp.path().join("glucose.jsonl");

    let m = merge_and_write_jsonl(Some(&jp), &[], &[r1], 200, 2).unwrap();
    assert!(jp.exists());
    assert!(!tmp.path().join("glucose.jsonl.1").exists());

    let m = merge_and_write_jsonl(Some(&jp), &m, &[r2], 200, 2).unwrap();
    assert!(tmp.path().join("glucose.jsonl.1").exists());
    assert_eq!(fs::read_to_string(&jp).unwrap().lines().count(), 1);

    let bridged = load_jsonl_readings(Some(&jp), true, MAX_MEMORY_READINGS);
    assert_eq!(bridged.len(), 2);

    let _m = merge_and_write_jsonl(Some(&jp), &m, std::slice::from_ref(&r3), 200, 2).unwrap();
    assert!(tmp.path().join("glucose.jsonl.1").exists());
    assert!(tmp.path().join("glucose.jsonl.2").exists());
    assert!(!tmp.path().join("glucose.jsonl.3").exists());

    let rotated = rotate_jsonl_if_needed(&jp, 1, 2).unwrap();
    assert!(rotated);
    assert!(!jp.exists());
    let latest = read_latest_reading(&jp, 128).unwrap();
    assert_eq!(latest.glucose_mgdl, r3.glucose_mgdl);
}

#[test]
fn test_default_paths_use_dot_sugar() {
    if std::env::var("SUGAR_DATA_DIR").is_err() && std::env::var("SUGARD_DATA_DIR").is_err() {
        if let Ok(home) = std::env::var("HOME") {
            let expected_dir = Path::new(&home).join(".sugar");
            assert_eq!(default_data_dir(), expected_dir);
            assert_eq!(
                default_jsonl_path(),
                expected_dir.join("logs").join("glucose.jsonl")
            );
        }
    }
}

#[test]
fn test_24h_stats_computation_and_rendering() {
    let now = Utc.with_ymd_and_hms(2026, 12, 19, 18, 0, 0).unwrap();
    let mk = |utc: &str, bg: u16| G7GlucoseReading {
        reading_utc: Some(utc.into()),
        received_utc: utc.into(),
        glucose_mgdl: Some(bg),
        ..serde_json::from_str("{}").unwrap()
    };

    // Include one reading older than 24h (must be excluded) + 4 readings within 24h across all 4 TIR buckets
    let recs = vec![
        mk("2026-12-18T17:55:00Z", 400), // 24h 5m ago -> excluded!
        mk("2026-12-18T18:05:00Z", 60),  // Low (<70)
        mk("2026-12-19T06:00:00Z", 120), // In range (70-180)
        mk("2026-12-19T12:00:00Z", 200), // High (181-250)
        mk("2026-12-19T17:55:00Z", 260), // VHigh (>250)
    ];

    let st = compute_24h_stats(&recs, now).unwrap();
    assert_eq!(st.count, 4);
    assert_eq!(st.min_mgdl, 60);
    assert_eq!(st.max_mgdl, 260);
    assert!((st.avg_mgdl - 160.0).abs() < 1e-6);
    assert!((st.median_mgdl - 160.0).abs() < 1e-6);
    // Variance = ((100^2 + 40^2 + 40^2 + 100^2) / 4) = 5800 -> SD = sqrt(5800) ≈ 76.1577
    assert!((st.std_dev_mgdl - 5800.0f64.sqrt()).abs() < 1e-6);
    assert!((st.cv_pct - (5800.0f64.sqrt() / 160.0 * 100.0)).abs() < 1e-6);
    assert!((st.pct_low - 25.0).abs() < 1e-6);
    assert!((st.pct_in_range - 25.0).abs() < 1e-6);
    assert!((st.pct_high - 25.0).abs() < 1e-6);
    assert!((st.pct_vhigh - 25.0).abs() < 1e-6);

    // Odd count median check
    let odd_recs = vec![
        mk("2026-12-19T15:00:00Z", 100),
        mk("2026-12-19T16:00:00Z", 140),
        mk("2026-12-19T17:00:00Z", 210),
    ];
    let st_odd = compute_24h_stats(&odd_recs, now).unwrap();
    assert_eq!(st_odd.median_mgdl, 140.0);

    // Dashboard renders 24h stats cleanly in both mg/dL & mmol/L with exact line widths
    let meta = DashboardMeta::default();
    for use_mmol in [false, true] {
        for use_color in [false, true] {
            for target_w in [60usize, 80, 110] {
                let d = render_dashboard(
                    &recs,
                    &meta,
                    &DashboardOptions {
                        status_line: None,
                        now: Some(now),
                        use_color,
                        use_mmol,
                        cols: Some(target_w),
                        rows: Some(32),
                        boluses: &[],
                    },
                );
                assert!(d.contains("24H STATS: Avg"));
                assert!(!d.contains("24H STATS ("));
                assert!(d.contains("24H RANGE:"));
                for line in d.lines() {
                    assert_eq!(
                        strip_ansi(line).chars().count(),
                        target_w,
                        "width mismatch w={target_w} mmol={use_mmol} color={use_color}"
                    );
                }
            }
        }
    }
}

#[test]
fn test_multi_sensor_dedup_and_backfill_isolation() {
    let act1 = Utc.with_ymd_and_hms(2026, 12, 10, 0, 0, 0).unwrap();
    let act2 = Utc.with_ymd_and_hms(2026, 12, 20, 0, 0, 0).unwrap();

    // Sensor 1 reading: seq=10, reading_ts_s=3000 (legacy untagged + tagged)
    let r_old_legacy = G7GlucoseReading {
        received_utc: "2026-12-10T00:50:00Z".into(),
        reading_utc: Some("2026-12-10T00:50:00Z".into()),
        timestamp_s: 3000,
        reading_ts_s: Some(3000),
        sequence: Some(10),
        glucose_mgdl: Some(120),
        sensor_address: None,
        ..serde_json::from_str("{}").unwrap()
    };
    let r_old_tagged = G7GlucoseReading {
        received_utc: "2026-12-10T00:55:00Z".into(),
        reading_utc: Some("2026-12-10T00:55:00Z".into()),
        timestamp_s: 3300,
        reading_ts_s: Some(3300),
        sequence: Some(11),
        glucose_mgdl: Some(122),
        sensor_address: Some("AA:BB:CC:DD:EE:01".into()),
        ..serde_json::from_str("{}").unwrap()
    };

    // Sensor 2 reading: same seq=10 / seq=11 and same sensor-relative timestamp_s=3000 / 3300, 10 days later!
    let r_new_10 = G7GlucoseReading {
        received_utc: "2026-12-20T00:50:00Z".into(),
        reading_utc: Some("2026-12-20T00:50:00Z".into()),
        timestamp_s: 3000,
        reading_ts_s: Some(3000),
        sequence: Some(10),
        glucose_mgdl: Some(140),
        sensor_address: Some("11:22:33:44:55:02".into()),
        ..serde_json::from_str("{}").unwrap()
    };
    let r_new_11 = G7GlucoseReading {
        received_utc: "2026-12-20T00:55:00Z".into(),
        reading_utc: Some("2026-12-20T00:55:00Z".into()),
        timestamp_s: 3300,
        reading_ts_s: Some(3300),
        sequence: Some(11),
        glucose_mgdl: Some(145),
        sensor_address: Some("11:22:33:44:55:02".into()),
        ..serde_json::from_str("{}").unwrap()
    };

    let existing = vec![r_old_legacy.clone(), r_old_tagged.clone()];
    // Neither new-sensor reading may collide with old sensor (legacy OR tagged)
    assert!(!is_duplicate_reading(&r_new_10, &existing));
    assert!(!is_duplicate_reading(&r_new_11, &existing));

    // Same sensor + same seq IS still detected as duplicate
    let mut all = existing.clone();
    all.push(r_new_10.clone());
    assert!(is_duplicate_reading(&r_new_10, &all));

    // Backfill timestamps for sensor 2 must exclude sensor 1 (both tagged and legacy)
    let ts_for_s2 = logged_timestamps_for_sensor(&all, "11:22:33:44:55:02", act2);
    assert_eq!(ts_for_s2, vec![3000]);

    // Backfill timestamps for sensor 1 include both its legacy untagged row (same activation_utc) and its tagged row
    let ts_for_s1 = logged_timestamps_for_sensor(&all, "AA:BB:CC:DD:EE:01", act1);
    assert_eq!(ts_for_s1, vec![3000, 3300]);
}

#[test]
fn test_active_sensor_and_pair_request_state_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let sp = tmp.path().join("state.json");

    let mut sensors = BTreeMap::new();
    sensors.insert(
        "AA:BB:CC:DD:EE:01".into(),
        SensorState {
            name: Some("DXCMold".into()),
            code: Some("1111".into()),
            updated_utc: Some("2026-12-20T10:00:00Z".into()),
            ..Default::default()
        },
    );
    sensors.insert(
        "11:22:33:44:55:02".into(),
        SensorState {
            name: Some("DXCMnew".into()),
            code: Some("2222".into()),
            updated_utc: Some("2026-12-19T10:00:00Z".into()),
            ..Default::default()
        },
    );

    let st = update_state(&sp, |s| {
        s.sensors = sensors;
        s.active_sensor = Some("11:22:33:44:55:02".into());
        s.pair_request = Some(PairRequest {
            code: "3333".into(),
            requested_utc: "2026-12-20T11:00:00Z".into(),
            exclude_addrs: vec!["11:22:33:44:55:02".into()],
            status: "scanning".into(),
            message: Some("Scanning...".into()),
            ..Default::default()
        });
    })
    .unwrap();

    // active_sensor takes precedence over updated_utc when resolving default target
    let (cd, nm, mac) = resolve_saved_sensor(&st, None, None, None);
    assert_eq!(cd.as_deref(), Some("2222"));
    assert_eq!(nm.as_deref(), Some("DXCMnew"));
    assert_eq!(mac.as_deref(), Some("11:22:33:44:55:02"));
    assert!(st.pair_request.as_ref().unwrap().is_active());
}

#[test]
fn test_warmup_and_expired_bar_and_dashboard_rendering() {
    let tmp = TempDir::new().unwrap();
    let jp = tmp.path().join("glucose.jsonl");
    let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();

    // 1. Warmup reading: uptime=600s (10 min in -> 17 min left of 27m G7 warmup), received 1 min ago -> ~16m left
    let warmup_rec = G7GlucoseReading {
        received_utc: "2026-12-20T11:59:00Z".into(),
        reading_utc: Some("2026-12-20T11:59:00Z".into()),
        timestamp_s: 600,
        reading_ts_s: Some(600),
        sequence: Some(2),
        glucose_mgdl: None,
        state_code: 0x02,
        state_name: "Warmup".into(),
        ..serde_json::from_str("{}").unwrap()
    };
    let w = format_widget(Some(&warmup_rec), Some(now), DEFAULT_STALE_MINUTES, false);
    assert_eq!(w.text, "WARMUP 16m");
    assert_eq!(w.color, COLOR_INFO);
    assert!(!w.stale);

    // Ensure read_latest_reading picks up warmup record over an older glucose reading
    let old_bg = G7GlucoseReading {
        received_utc: "2026-12-20T11:00:00Z".into(),
        reading_utc: Some("2026-12-20T11:00:00Z".into()),
        timestamp_s: 800_000,
        reading_ts_s: Some(800_000),
        sequence: Some(2600),
        glucose_mgdl: Some(115),
        state_code: 0x06,
        state_name: "OK".into(),
        ..serde_json::from_str("{}").unwrap()
    };
    let _ = merge_and_write_jsonl(
        Some(&jp),
        &[],
        &[old_bg.clone(), warmup_rec.clone()],
        DEFAULT_LOG_MAX_BYTES,
        DEFAULT_LOG_BACKUPS,
    )
    .unwrap();
    let latest = read_latest_reading(&jp, 128).unwrap();
    assert_eq!(latest.state_code, 0x02);
    assert_eq!(latest.glucose_mgdl, None);

    // 2. Expired, Stopped, Failed, Wait states
    for (code, expected_txt, expected_col) in [
        (0x0F, "EXPIRED", COLOR_HIGH),
        (0x01, "STOPPED", COLOR_HIGH),
        (0x10, "FAILED", COLOR_LOW),
        (0x12, "WAIT", COLOR_HIGH),
    ] {
        let rec = G7GlucoseReading {
            received_utc: "2026-12-20T11:59:00Z".into(),
            reading_utc: Some("2026-12-20T11:59:00Z".into()),
            timestamp_s: 900_000,
            glucose_mgdl: None,
            state_code: code,
            state_name: format!("State_{code}"),
            ..serde_json::from_str("{}").unwrap()
        };
        let wd = format_widget(Some(&rec), Some(now), DEFAULT_STALE_MINUTES, false);
        assert_eq!(wd.text, expected_txt);
        assert_eq!(wd.color, expected_col);
        assert!(!wd.urgent);
    }

    // 3. Dashboard hero shows WARMUP, EXPIRED, and active PAIRING while preserving exact 84x16 box geometry
    let meta = DashboardMeta::default();
    let d_warm = render_dashboard(
        std::slice::from_ref(&warmup_rec),
        &meta,
        &DashboardOptions {
            status_line: None,
            now: Some(now),
            use_color: true,
            use_mmol: false,
            cols: Some(84),
            rows: Some(16),
            boluses: &[],
        },
    );
    assert!(d_warm.contains("WARMUP"));
    assert!(d_warm.contains("~16m remaining"));
    assert!(!d_warm.contains("HARDWARE: Warmup"));
    for line in d_warm.lines() {
        assert_eq!(strip_ansi(line).chars().count(), 84);
    }

    let meta_pair = DashboardMeta::default().with_pair_request(Some(PairRequest {
        code: "4321".into(),
        requested_utc: "2026-12-20T11:59:00Z".into(),
        status: "scanning".into(),
        ..Default::default()
    }));
    let d_pair = render_dashboard(
        &[old_bg],
        &meta_pair,
        &DashboardOptions {
            status_line: None,
            now: Some(now),
            use_color: false,
            use_mmol: false,
            cols: Some(84),
            rows: Some(16),
            boluses: &[],
        },
    );
    assert!(d_pair.contains("PAIRING code 4321"));
}
