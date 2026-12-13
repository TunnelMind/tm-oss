//! The live local-model slot is gone (spec 027 rule 2.3, as amended in
//! tm-weather#98): a forecast reveal's `advisory.local_model` is
//! `none` and nothing else. Published reveals keep their bytes; a reveal
//! carrying `widen_bp` or `veto` no longer parses, so it cannot verify.

use std::path::Path;

use serde_json::Value;
use wx_receipt_verify::*;

/// A reveal as published before this change (the same pinned bytes as
/// wx-receipt/tests/market_implied.rs `reveal_without_market_implied_is_unchanged`).
const REVEAL: &str = r#"{"seq":0,"prev":null,"type":"wx.forecast.reveal","commit_ref":"","salt":"0000000000000000000000000000000000000000000000000000000000000000","station":"KNYC","climate_day":"2026-10-28","slot_id":"KNYC-2026-10-28-1400","decision_time":"2026-10-28T18:00:00.000Z","inputs":[],"running_max_f":54,"running_max_source":"metar","predictive":{"mu_centi_f":5480,"sigma_centi_f":90,"fallback":false},"brackets":[],"advisory":{"local_model":"none","text_hash":null},"decision":"NoMarket"}"#;

#[test]
fn none_parses_and_keeps_its_bytes() {
    let p: Payload = serde_json::from_str(REVEAL).unwrap();
    assert_eq!(serde_json::to_string(&p).unwrap(), REVEAL);
}

#[test]
fn widen_and_veto_are_refused() {
    for local_model in [serde_json::json!({"widen_bp": 150}), Value::from("veto")] {
        let mut v: Value = serde_json::from_str(REVEAL).unwrap();
        v["advisory"]["local_model"] = local_model.clone();
        assert!(
            serde_json::from_value::<Payload>(v).is_err(),
            "{local_model} parsed"
        );
    }
}

/// Every published reveal in the day-mean fixtures (copied from the public
/// log) still parses, and each carries `none`.
#[test]
fn published_reveals_still_parse() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/day-mean");
    let mut reveals = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let raw: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        if raw["payload"]["type"] != "wx.forecast.reveal" {
            continue;
        }
        assert_eq!(
            raw["payload"]["advisory"]["local_model"], "none",
            "{path:?}"
        );
        serde_json::from_value::<Payload>(raw["payload"].clone())
            .unwrap_or_else(|e| panic!("{path:?}: {e}"));
        reveals += 1;
    }
    assert_eq!(reveals, 29);
}
