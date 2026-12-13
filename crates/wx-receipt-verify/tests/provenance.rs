//! Spec 052 (ADR-006) back-compat and shape tests for the two provenance
//! fields: `ForecastCommit.gate_hash` and the reshaped `wx.model_version`.
//!
//! (a) is the guard and passes on the pre-052 code too: a commit signed before
//! `gate_hash` existed must re-serialize to the same JCS bytes, or its
//! signature, payload_hash and chain link break. (b)-(d) do not compile on the
//! pre-052 code (no `gate_hash` field; the old `ModelVersion` had `fit` /
//! `validation`).

use serde_json::{json, Value};
use wx_receipt_verify::receipt::jcs_bytes;
use wx_receipt_verify::{Agent, ArchiveCeiling, Body, ForecastCommit, ModelVersion, Payload};

/// JCS bytes of `v` after a parse through `Payload` and back.
fn roundtrip(v: &Value) -> Vec<u8> {
    let p: Payload = serde_json::from_value(v.clone()).expect("parses as Payload");
    jcs_bytes(&serde_json::to_value(&p).unwrap()).unwrap()
}

/// Exactly the key set of `docs/receipts.md:25` (the wx.forecast.commit row),
/// plus the envelope's `type`, `seq`, `prev`. No `gate_hash`.
fn old_commit() -> Value {
    json!({
        "type": "wx.forecast.commit",
        "seq": 3,
        "prev": "ab".repeat(32),
        "station": "KNYC",
        "series": "KXHIGHNY",
        "climate_day": "2026-11-14",
        "slot_id": "2026-11-14T15:00Z",
        "decision_time": "2026-11-14T15:00:02.123Z",
        "commitment": "cd".repeat(32),
        "agent": {
            "tm_weather_sha": "b9e98c8",
            "wx_model_version": "ef".repeat(32),
            "calibrator_id": "uncalibrated_v0"
        },
        "archive_ceiling": { "last_first_seen_used": "2026-11-14T14:56:00Z" }
    })
}

#[test]
fn old_commit_byte_identical() {
    let v = old_commit();
    assert_eq!(roundtrip(&v), jcs_bytes(&v).unwrap());
}

#[test]
fn commit_with_gate_hash_roundtrips() {
    let gate = "0a".repeat(32);
    let mut v = old_commit();
    v["gate_hash"] = json!(gate);
    assert_eq!(roundtrip(&v), jcs_bytes(&v).unwrap());
    let p: Payload = serde_json::from_value(v).unwrap();
    let Body::ForecastCommit(c) = p.body else {
        panic!("not a commit")
    };
    assert_eq!(c.gate_hash.as_deref(), Some(gate.as_str()));

    // None is omitted, never written as null.
    let c = ForecastCommit {
        station: "KNYC".into(),
        series: "KXHIGHNY".into(),
        climate_day: "2026-11-14".into(),
        slot_id: "s".into(),
        decision_time: "2026-11-14T15:00:00Z".into(),
        commitment: "c".into(),
        agent: Agent {
            tm_weather_sha: "x".into(),
            wx_model_version: "m".into(),
            calibrator_id: "k".into(),
        },
        archive_ceiling: ArchiveCeiling {
            last_first_seen_used: "t".into(),
        },
        gate_hash: None,
    };
    assert!(serde_json::to_value(&c).unwrap().get("gate_hash").is_none());
}

/// An ADR-006 `wx.model_version` record (stream `_global`, no `station`).
fn model_record() -> Value {
    json!({
        "type": "wx.model_version",
        "seq": 0,
        "prev": null,
        "wx_model_sha": "11".repeat(32),
        "model_file_sha256": "22".repeat(32),
        "calibrator_id": "uncalibrated_v0",
        "training": {
            "dataset_sha256": "33".repeat(32),
            "first_day": "2024-01-01",
            "last_day": "2026-10-31",
            "input_count": 812
        },
        "evaluation": {
            "name": "kill_test",
            "source": "b9e98c8",
            "pass": true,
            "gain_milli": 42,
            "ci_lo_milli": -3,
            "ci_hi_milli": 87
        },
        "approved_by": "test-approver",
        "effective_from": "2026-11-16T00:00:00Z"
    })
}

#[test]
fn model_version_roundtrips() {
    let v = model_record();
    assert_eq!(roundtrip(&v), jcs_bytes(&v).unwrap());
    let p: Payload = serde_json::from_value(v).unwrap();
    let Body::ModelVersion(m) = p.body else {
        panic!("not a model record")
    };
    let m: ModelVersion = m;
    assert_eq!(m.training.input_count, 812);
    assert_eq!(m.evaluation.ci_lo_milli, -3);
}

#[test]
fn model_version_refuses_unknown() {
    // Top level, and inside each block.
    for path in [&[][..], &["training"][..], &["evaluation"][..]] {
        let mut v = model_record();
        let mut at = &mut v;
        for k in path {
            at = &mut at[*k];
        }
        at["extra"] = json!(1);
        assert!(
            serde_json::from_value::<Payload>(v).is_err(),
            "extra key at {path:?} parsed"
        );
    }
}

/// Every `wx.forecast.commit` under `$WX_COMMIT_DIR` (any depth, `*.json`
/// files holding a Receipt v1) re-serializes byte-identically. Run against a
/// real archive: `WX_COMMIT_DIR=<run dir> cargo test --test provenance -- --ignored`.
#[test]
#[ignore]
fn commit_roundtrip_dir() {
    let dir = std::env::var("WX_COMMIT_DIR").expect("set WX_COMMIT_DIR");
    let (mut ok, mut n) = (0, 0);
    let mut stack = vec![std::path::PathBuf::from(dir)];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|x| x != "json") {
                continue;
            }
            let Ok(v) = serde_json::from_slice::<Value>(&std::fs::read(&path).unwrap()) else {
                continue;
            };
            let Some(payload) = v.get("payload") else {
                continue;
            };
            if payload["type"] != "wx.forecast.commit" {
                continue;
            }
            n += 1;
            let same = serde_json::from_value::<Payload>(payload.clone())
                .ok()
                .map(|p| jcs_bytes(&serde_json::to_value(&p).unwrap()).unwrap())
                == Some(jcs_bytes(payload).unwrap());
            if same {
                ok += 1;
            } else {
                eprintln!("differs: {}", path.display());
            }
        }
    }
    println!("roundtrip: {ok} of {n} byte-identical");
    assert!(n > 0, "no wx.forecast.commit under WX_COMMIT_DIR");
    assert_eq!(ok, n);
}

// Check 11, gate_hash part (ADR-006 (d)). The two failure tests below fail on
// the pre-052 code: it never prints a `FAIL 11` line, so a malformed gate_hash
// passed unremarked. The other two pass on both.
//
// wx-receipt's archive builder (tests/verify.rs) signs with rune-record, which
// this crate cannot use outside its parity test, so these archives are the
// smallest that load: one commit receipt, signed here with ring's Ed25519 over
// the receipt_v1 wire rules (src/receipt.rs). A lone commit fails other checks
// (no schedule, no reveal); these tests look only at check 11's lines.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair};

const COMMIT_ID: &str = "rcpt-commit-1";

/// A signed Receipt v1 around `payload`; returns it and the pubkey hex.
fn sign(payload: Value) -> (Value, String) {
    let key = new_key();
    let rec = sign_with(&key, COMMIT_ID, "2026-11-14T15:00:03Z", payload);
    (rec, hex::encode(key.public_key().as_ref()))
}

fn new_key() -> Ed25519KeyPair {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

/// A Receipt v1 around `payload`, signed by `key`, with this id and timestamp.
fn sign_with(key: &Ed25519KeyPair, id: &str, timestamp: &str, payload: Value) -> Value {
    let hash = format!(
        "0x{}",
        wx_receipt_verify::receipt::sha256_hex(&jcs_bytes(&payload).unwrap())
    );
    // Signed bytes: the receipt minus `payload` and `signature.value`.
    let mut rec = json!({
        "receipt_version": "1.0",
        "receipt_id": id,
        "timestamp": timestamp,
        "payload_hash": hash,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": "test",
            "public_key": B64.encode(key.public_key().as_ref()),
        },
    });
    let sig = key.sign(&jcs_bytes(&rec).unwrap());
    rec["signature"]["value"] = json!(B64.encode(sig.as_ref()));
    rec["payload"] = payload;
    rec
}

/// Run the built verifier on an archive holding only `commit`: (exit code, stdout).
fn verify_commit(mut commit: Value) -> (i32, String) {
    commit["seq"] = json!(0);
    commit["prev"] = Value::Null;
    let (rec, pubkey) = sign(commit);
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("receipts")).unwrap();
    std::fs::write(d.path().join("receipts/commit.json"), rec.to_string()).unwrap();
    std::fs::write(d.path().join("manifest.json"), "[]").unwrap();
    std::fs::write(d.path().join("ledger.json"), r#"{"net_cents": 0}"#).unwrap();
    let stations = d.path().join("stations.json");
    std::fs::write(&stations, r#"{"KNYC": {"nws_settled": true}}"#).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_wx-receipt-verify"))
        .arg("verify")
        .arg(d.path())
        .args(["--pubkey", &pubkey, "--stations"])
        .arg(&stations)
        .arg("--accept-unproven-schedule")
        .output()
        .unwrap();
    let code = out.status.code().unwrap();
    assert!(
        code < 2,
        "usage error: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (code, String::from_utf8(out.stdout).unwrap())
}

fn check_11_lines(out: &str) -> Vec<&str> {
    out.lines().filter(|l| l.starts_with("FAIL 11 ")).collect()
}

fn with_gate(gate: &str) -> Value {
    let mut v = old_commit();
    v["gate_hash"] = json!(gate);
    v
}

#[test]
fn gate_hash_not_hex_fails_11() {
    let (code, out) = verify_commit(with_gate("ABC"));
    assert_eq!(code, 1, "{out}");
    assert_eq!(
        check_11_lines(&out),
        [format!(
            "FAIL 11 gate_hash: {COMMIT_ID}: not 64 lowercase hex"
        )],
        "{out}"
    );
}

#[test]
fn gate_hash_63_hex_fails_11() {
    let (code, out) = verify_commit(with_gate(&"a".repeat(63)));
    assert_eq!(code, 1, "{out}");
    assert_eq!(
        check_11_lines(&out),
        [format!(
            "FAIL 11 gate_hash: {COMMIT_ID}: not 64 lowercase hex"
        )],
        "{out}"
    );
}

#[test]
fn gate_hash_valid_or_absent_adds_no_line() {
    let (_, absent) = verify_commit(old_commit());
    let (_, valid) = verify_commit(with_gate(&"0a".repeat(32)));
    assert!(check_11_lines(&absent).is_empty(), "{absent}");
    assert!(check_11_lines(&valid).is_empty(), "{valid}");
    // Same lines either way, up to the payload_hash a few of them quote.
    assert_eq!(
        absent.lines().count(),
        valid.lines().count(),
        "{absent}\n---\n{valid}"
    );
}

// Check 11, model-record part (ADR-006 (d)). Every failure test below passes
// (wrongly) on the pre-T004 code: it printed no `FAIL 11 model_record` line,
// so a late, back-dated, duplicated or missing record went unremarked.

use std::collections::BTreeMap;
use wx_receipt_verify::verify::{check_provenance, Archive, Report, MODEL_RECORD_REQUIRED_FROM};

/// The model `old_commit()` names.
fn model_sha() -> String {
    "ef".repeat(32)
}

/// `old_commit()`'s model record, effective well before the commit.
fn record() -> Value {
    let mut v = model_record();
    v["wx_model_sha"] = json!(model_sha());
    v["effective_from"] = json!("2026-11-14T14:00:00Z");
    v
}

/// An archive dir: `old_commit()` plus a record per (timestamp, payload),
/// all signed by one key. Returns the dir and the pubkey hex.
fn archive(records: &[(&str, Value)]) -> (tempfile::TempDir, String) {
    let key = new_key();
    let d = tempfile::tempdir().unwrap();
    let rd = d.path().join("receipts");
    std::fs::create_dir(&rd).unwrap();
    let mut commit = old_commit();
    commit["seq"] = json!(0);
    commit["prev"] = Value::Null;
    let c = sign_with(&key, COMMIT_ID, "2026-11-14T15:00:03Z", commit);
    std::fs::write(rd.join("commit.json"), c.to_string()).unwrap();
    for (i, (ts, payload)) in records.iter().enumerate() {
        let rec = sign_with(&key, &format!("rcpt-model-{i}"), ts, payload.clone());
        std::fs::write(rd.join(format!("model-{i}.json")), rec.to_string()).unwrap();
    }
    std::fs::write(d.path().join("manifest.json"), "[]").unwrap();
    std::fs::write(d.path().join("ledger.json"), r#"{"net_cents": 0}"#).unwrap();
    (d, hex::encode(key.public_key().as_ref()))
}

/// The built verifier's check-11 lines on `archive(records)`, and its exit code.
fn verify_records(records: &[(&str, Value)]) -> (i32, Vec<String>) {
    let (d, pubkey) = archive(records);
    let stations = d.path().join("stations.json");
    std::fs::write(&stations, r#"{"KNYC": {"nws_settled": true}}"#).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_wx-receipt-verify"))
        .arg("verify")
        .arg(d.path())
        .args(["--pubkey", &pubkey, "--stations"])
        .arg(&stations)
        .arg("--accept-unproven-schedule")
        .output()
        .unwrap();
    let code = out.status.code().unwrap();
    assert!(
        code < 2,
        "usage error: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = String::from_utf8(out.stdout).unwrap();
    (
        code,
        check_11_lines(&out).into_iter().map(String::from).collect(),
    )
}

/// check_provenance alone on `archive(records)`, with check 1's genTime map
/// `gen` and a required-from date, as verify_as_of passes its instant.
fn provenance(
    records: &[(&str, Value)],
    gen: impl Fn(&Archive) -> BTreeMap<String, i64>,
    required_from: Option<&str>,
) -> Vec<String> {
    let (d, _) = archive(records);
    let a = Archive::load(d.path()).unwrap();
    let mut r = Report::default();
    check_provenance(&a, &gen(&a), required_from, &mut r);
    r.failures
}

const LATE: &str = "record at 2026-11-14T15:00:02.123Z is not before the first commit naming it \
                    (2026-11-14T15:00Z at 2026-11-14T15:00:02.123Z)";

#[test]
fn model_record_before_first_commit_passes() {
    let (_, lines) = verify_records(&[("2026-11-14T15:00:02.122Z", record())]);
    assert!(lines.is_empty(), "{lines:?}");
}

#[test]
fn model_record_at_first_commit_fails_11() {
    let (code, lines) = verify_records(&[("2026-11-14T15:00:02.123Z", record())]);
    assert_eq!(code, 1);
    assert_eq!(
        lines,
        [format!("FAIL 11 model_record: {}: {LATE}", model_sha())]
    );
}

#[test]
fn model_record_after_first_commit_fails_11() {
    let (_, lines) = verify_records(&[("2026-11-14T16:00:00Z", record())]);
    assert_eq!(
        lines,
        [format!(
            "FAIL 11 model_record: {}: record at 2026-11-14T16:00:00Z is not before the first commit \
             naming it (2026-11-14T15:00Z at 2026-11-14T15:00:02.123Z)",
            model_sha()
        )]
    );
}

#[test]
fn model_record_time_is_tsa_gentime_when_proven() {
    // The receipt timestamp is an hour early; check 1's verified genTime
    // (unix s) for the record is what counts.
    let rec = [("2026-11-14T14:00:00Z", record())];
    let gen_at = |secs: i64| {
        move |a: &Archive| -> BTreeMap<String, i64> {
            a.receipts
                .iter()
                .filter(|r| r.file.starts_with("model-"))
                .map(|r| (r.hash.clone(), secs))
                .collect()
        }
    };
    // 2026-11-14T15:00:02Z, 123 ms before the commit: passes.
    assert!(provenance(&rec, gen_at(1_794_668_402), None).is_empty());
    // One second later: fails, quoting the genTime, not the timestamp.
    assert_eq!(
        provenance(&rec, gen_at(1_794_668_403), None),
        [format!(
            "FAIL 11 model_record: {}: record at 2026-11-14T15:00:03Z is not before the first commit \
             naming it (2026-11-14T15:00Z at 2026-11-14T15:00:02.123Z)",
            model_sha()
        )]
    );
}

#[test]
fn model_record_effective_after_first_commit_fails_11() {
    let mut v = record();
    v["effective_from"] = json!("2026-11-14T15:00:03Z");
    let (code, lines) = verify_records(&[("2026-11-14T14:00:00Z", v)]);
    assert_eq!(code, 1);
    assert_eq!(
        lines,
        [format!(
            "FAIL 11 model_record: {}: effective_from 2026-11-14T15:00:03Z is after the first commit \
             naming it (2026-11-14T15:00Z)",
            model_sha()
        )]
    );
}

#[test]
fn two_model_records_fail_11() {
    let (code, lines) = verify_records(&[
        ("2026-11-14T14:00:00Z", record()),
        ("2026-11-14T14:30:00Z", record()),
    ]);
    assert_eq!(code, 1);
    assert_eq!(
        lines,
        [format!("FAIL 11 model_record: {}: 2 records", model_sha())]
    );
}

#[test]
fn no_model_record_silent_until_required() {
    assert_eq!(MODEL_RECORD_REQUIRED_FROM, None);
    // The built verifier (the const) prints no check-11 line.
    let (_, lines) = verify_records(&[]);
    assert!(lines.is_empty(), "{lines:?}");
    let none = |_: &Archive| BTreeMap::new();
    assert!(provenance(&[], none, None).is_empty());
    // A required-from after the commit: still silent.
    assert!(provenance(&[], none, Some("2026-11-14T15:00:02.124Z")).is_empty());
    // At or before the commit's decision_time: FAIL.
    let want = [format!(
        "FAIL 11 model_record: {}: no wx.model_version record",
        model_sha()
    )];
    assert_eq!(
        provenance(&[], none, Some("2026-11-14T15:00:02.123Z")),
        want
    );
    assert_eq!(provenance(&[], none, Some("2026-11-01T00:00:00Z")), want);
}
