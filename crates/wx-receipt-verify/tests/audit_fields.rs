//! ADR-004 forecast audit fields (spec 044 T002): the new optional fields
//! round-trip byte-identically, old reveals still do, and neither `recommend`
//! nor the market block admits a size, price level or book.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use wx_receipt_verify::receipt::jcs_bytes;
use wx_receipt_verify::Payload;

/// Every `*.json` file under `dir`, recursively.
fn json_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            json_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "json") {
            out.push(p);
        }
    }
}

/// The payloads of every forecast reveal receipt under `dir` whose name ends in `suffix`.
fn reveal_payloads(dir: &Path, suffix: &str) -> Vec<(PathBuf, Value)> {
    let mut files = Vec::new();
    json_files(dir, &mut files);
    files
        .into_iter()
        .filter(|p| p.to_string_lossy().ends_with(suffix))
        .filter_map(|p| {
            let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            let payload = v.get("payload")?.clone();
            (payload["type"] == "wx.forecast.reveal").then_some((p, payload))
        })
        .collect()
}

/// True when `payload` parses as [`Payload`] and re-serializes to the same JCS bytes.
fn roundtrips(payload: &Value) -> bool {
    let Ok(typed) = serde_json::from_value::<Payload>(payload.clone()) else {
        return false;
    };
    jcs_bytes(&serde_json::to_value(typed).unwrap()).unwrap() == jcs_bytes(payload).unwrap()
}

/// A minimal reveal payload with none of the ADR-004 fields.
fn reveal() -> Value {
    json!({
        "type": "wx.forecast.reveal",
        "seq": 3,
        "prev": "0xab",
        "commit_ref": "0xcd",
        "salt": "00",
        "station": "KDEN",
        "climate_day": "2026-11-15",
        "slot_id": "KDEN-2026-11-15-1500",
        "decision_time": "2026-11-15T22:00:00.000Z",
        "inputs": [{
            "source": "metar",
            "product_id": "p1",
            "sha256": "11",
            "first_seen": "2026-11-15T21:55:00.000Z"
        }],
        "running_max_f": 61,
        "running_max_source": "metar",
        "predictive": {"mu_centi_f": 6200, "sigma_centi_f": 150, "fallback": false},
        "brackets": [{"lo": null, "hi": 61, "p_bp": 4000}, {"lo": 62, "hi": null, "p_bp": 6000}],
        "advisory": {"local_model": "none", "text_hash": null},
        "decision": {"Reject": {"rule_id": "win_prob_below_min", "reason_code": "win_prob_below_min"}}
    })
}

fn market_implied() -> Value {
    json!({
        "bracket_p_bp": [{"ticker": "T-B61", "p_bp": 4100}, {"ticker": "T-T62", "p_bp": 5900}],
        "p_gap_bp": [{"k_f": 1, "p_bp": 5000}],
        "basis": "mid",
        "computed_at": "2026-11-15T22:00:00.000Z"
    })
}

fn parses(payload: Value) -> bool {
    serde_json::from_value::<Payload>(payload).is_ok()
}

#[test]
fn fixtures_roundtrip_byte_identical() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let reveals = reveal_payloads(&dir, ".revealed.json");
    assert!(
        !reveals.is_empty(),
        "no reveal fixtures under {}",
        dir.display()
    );
    for (p, payload) in &reveals {
        assert!(roundtrips(payload), "{} does not round-trip", p.display());
    }
}

#[test]
fn new_fields_roundtrip() {
    let mut r = reveal();
    let input = &mut r["inputs"][0];
    input["issued_at"] = json!("2026-11-15T21:53:00Z");
    input["age_s"] = json!(420);
    input["feed_received_at"] = json!("2026-11-15T21:54:12Z");
    r["clock_offset_ms"] = json!(-37);
    r["market_implied_absent"] = json!("no_ask");
    r["recommend"] = json!({"side": "no", "bracket_idx": 1, "limit_cents": 41, "edge_bp": 212});

    // Every ADR-004 field is present in the typed, JCS-canonical form.
    let typed: Payload = serde_json::from_value(r.clone()).unwrap();
    let out = serde_json::to_value(typed).unwrap();
    assert_eq!(out["inputs"][0]["issued_at"], json!("2026-11-15T21:53:00Z"));
    assert_eq!(out["inputs"][0]["age_s"], json!(420));
    assert_eq!(
        out["inputs"][0]["feed_received_at"],
        json!("2026-11-15T21:54:12Z")
    );
    assert_eq!(out["clock_offset_ms"], json!(-37));
    assert_eq!(out["market_implied_absent"], json!("no_ask"));
    assert_eq!(
        out["recommend"],
        json!({"side": "no", "bracket_idx": 1, "limit_cents": 41, "edge_bp": 212})
    );
    assert_eq!(
        jcs_bytes(&out).unwrap(),
        jcs_bytes(&r).unwrap(),
        "the typed fields must serialize to the same canonical bytes"
    );

    // A negative age is allowed (ADR-004: never clamped).
    r["inputs"][0]["age_s"] = json!(-30);
    assert!(roundtrips(&r));
    // And the reveal without them still round-trips, nothing written as null.
    assert!(roundtrips(&reveal()));
}

/// Fable r1 on tm-weather#96: one closed code, never a list of markets.
#[test]
fn market_implied_absent_is_one_closed_code() {
    for bad in [json!("no_bid"), json!(["KXHIGHNY-B1"]), json!("")] {
        let mut r = reveal();
        r["market_implied_absent"] = bad.clone();
        assert!(!parses(r), "{bad} parsed");
    }
}

#[test]
fn recommend_refuses_size_and_unknown() {
    let ok = json!({"side": "yes", "bracket_idx": 0, "limit_cents": 40, "edge_bp": -5});
    let mut r = reveal();
    r["recommend"] = ok.clone();
    assert!(parses(r), "the four ADR-004 fields must parse");
    for extra in ["count", "size", "price_cents", "book"] {
        let mut rec = ok.clone();
        rec[extra] = json!(1);
        let mut r = reveal();
        r["recommend"] = rec;
        assert!(!parses(r), "recommend with `{extra}` parsed");
    }
}

#[test]
fn market_block_still_refuses_price() {
    let mut r = reveal();
    r["market_implied"] = market_implied();
    assert!(parses(r), "a clean market block must parse");
    for extra in ["price_cents", "size", "levels"] {
        let mut block = market_implied();
        block[extra] = json!(1);
        let mut r = reveal();
        r["market_implied"] = block;
        assert!(!parses(r), "market_implied with `{extra}` parsed");

        let mut block = market_implied();
        block["bracket_p_bp"][0][extra] = json!(1);
        let mut r = reveal();
        r["market_implied"] = block;
        assert!(!parses(r), "market_implied row with `{extra}` parsed");
    }
}

/// Over the public log: `WX_REVEAL_DIR=<dir> cargo test --test audit_fields -- --ignored`.
#[test]
#[ignore]
fn reveal_roundtrip_dir() {
    let dir = std::env::var("WX_REVEAL_DIR").expect("set WX_REVEAL_DIR");
    let reveals = reveal_payloads(Path::new(&dir), ".json");
    let n = reveals.len();
    let ok = reveals.iter().filter(|(_, p)| roundtrips(p)).count();
    println!("roundtrip: {ok} of {n} byte-identical");
    for (p, payload) in &reveals {
        if !roundtrips(payload) {
            println!("not byte-identical: {}", p.display());
        }
    }
    assert!(n > 0, "no wx.forecast.reveal receipts under {dir}");
    assert_eq!(ok, n);
}
