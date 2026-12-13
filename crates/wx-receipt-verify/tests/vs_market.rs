//! `market::decisions` (spec 051 FR-002–FR-005) over the published
//! `day-mean` fixtures. Every expected number below was worked from the
//! fixture JSON bytes (brackets, market_implied, observed_high_f, Accept),
//! never read back from this code's output.

use std::path::Path;

use serde_json::{json, Value};

use wx_receipt_verify::market::{self, Decisions};
use wx_receipt_verify::verify::Archive;
use wx_receipt_verify::Side;

/// The fixtures copied into the verifier's archive layout (`receipts/`,
/// `manifest.json`, `ledger.json`). Unsigned or edited files still load:
/// `Archive::load` does not check signatures.
fn day_mean_dir() -> tempfile::TempDir {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/day-mean");
    let d = tempfile::tempdir().unwrap();
    let rdir = d.path().join("receipts");
    std::fs::create_dir(&rdir).unwrap();
    for e in std::fs::read_dir(&src).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "json") {
            std::fs::copy(&p, rdir.join(p.file_name().unwrap())).unwrap();
        }
    }
    std::fs::write(d.path().join("manifest.json"), "[]").unwrap();
    std::fs::write(d.path().join("ledger.json"), r#"{"net_cents":0}"#).unwrap();
    d
}

fn day_mean_archive() -> (tempfile::TempDir, Archive) {
    let d = day_mean_dir();
    let a = Archive::load(d.path()).unwrap();
    (d, a)
}

/// Rewrite one copied receipt in place.
fn edit(d: &Path, file: &str, f: impl FnOnce(&mut Value)) {
    let p = d.join("receipts").join(file);
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    f(&mut v);
    std::fs::write(&p, v.to_string()).unwrap();
}

/// The row whose `slot_id` is `slot` (e.g. `KDEN-2026-10-30-1500`).
fn row<'a>(d: &'a Decisions, slot: &str) -> &'a market::DecisionRow {
    d.rows
        .iter()
        .find(|r| r.slot_id == slot)
        .unwrap_or_else(|| panic!("no row {slot}"))
}

#[test]
fn day_mean_decisions() {
    let (_d, a) = day_mean_archive();
    let d = market::decisions(&a);

    // 29 reveals, every one listed by an NWS settlement with observed_high_f
    // and a bracket holding it: no skips, one row each.
    assert!(d.skipped.is_empty(), "{:?}", d.skipped);
    assert_eq!(d.rows.len(), 29);
    // No wx.bet.refused in these fixtures.
    assert!(d.refused.is_empty());
    // Bets: KDEN 10-30 1500 and KDEN 10-31 1500 (the only two Accepts).
    assert_eq!(d.rows.iter().filter(|r| r.action == "bet").count(), 2);
    // market_implied absent on 7 reveals (no_reference): KDEN 10-30, 11-02
    // and 11-03 1700, KMDW 11-03 1600 and 1700, KMIA 11-03 1500 and 1600.
    let no_ref: Vec<_> = d
        .rows
        .iter()
        .filter(|r| r.brier_mkt_micro.is_none())
        .map(|r| r.slot_id.as_str())
        .collect();
    assert_eq!(no_ref.len(), 7, "{no_ref:?}");

    // KDEN 2026-10-30 slot 1500: high 63 °F, k = 4 (63..=64). Ours
    // [297,1763,340,378,274,6948]: (297²+1763²+340²+378²+9726²+6948²)/100
    // = 1463246. Market [93,93,280,654,8133,747]: 45671. Accept NO on 4,
    // which held 63, so NO lost: 53×(0−18)−55 = −1009; taker-1 0−18−fee(1,18)=2
    // → −20.
    let r = row(&d, "KDEN-2026-10-30-1500");
    assert_eq!(r.action, "bet");
    assert_eq!(r.side, Some(Side::No));
    assert_eq!(r.won, Some(false));
    assert_eq!(r.brier_ours_micro, 1463246);
    assert_eq!(r.brier_mkt_micro, Some(45671));
    assert_eq!(r.diff_micro, Some(1417575));
    assert_eq!(r.pnl_agent_fill_cents, -1009);
    assert_eq!(r.pnl_taker1_cents, -20);
    assert!(!r.sum_not_10000);

    // KDEN 2026-10-30 slot 1400: Reject calibration_not_passed. Ours is
    // learn-0001 B1.3 vector (c) [548,7382,627,698,506,239], k = 4.
    // Market [97,194,97,1359,6215,2038]: 203830.
    let r = row(&d, "KDEN-2026-10-30-1400");
    assert_eq!(r.action, "abstain");
    assert_eq!(r.reason_code.as_deref(), Some("calibration_not_passed"));
    assert_eq!((r.side, r.won), (None, None));
    assert_eq!((r.pnl_agent_fill_cents, r.pnl_taker1_cents), (0, 0));
    assert_eq!(r.brier_ours_micro, 1458677);
    assert_eq!(r.brier_mkt_micro, Some(203830));
    assert_eq!(r.diff_micro, Some(1254847));

    // KDEN 2026-10-30 slot 1700: no market_implied. Ours p_bp at k = 4 is
    // 9777: ((10000−9777)² + the other five squared)/100 = 830.
    let r = row(&d, "KDEN-2026-10-30-1700");
    assert_eq!(r.action, "abstain");
    assert_eq!(r.brier_ours_micro, 830);
    assert_eq!(r.brier_mkt_micro, None);
    assert_eq!(r.diff_micro, None);
    assert!(no_ref.contains(&"KDEN-2026-10-30-1700"));

    // KDEN 2026-10-31 slot 1500: brackets sum to 10001, scored as published
    // and flagged. High 58, k = 5. Accept NO on 5 lost: 13×(0−75)−18 = −993
    // (the settlement's net_cents).
    let r = row(&d, "KDEN-2026-10-31-1500");
    assert!(r.sum_not_10000);
    assert_eq!(r.action, "bet");
    assert_eq!(r.brier_ours_micro, 1677908);
    assert_eq!(r.brier_mkt_micro, Some(928815));
    assert_eq!(r.pnl_agent_fill_cents, -993);

    // Every reveal summing to 9999 or 10001 is flagged, and only those:
    // KDEN 10-31 1500/1700, KDEN 11-02 1400/1500/1600, KMDW 10-30 1400/1500,
    // KMDW 11-03 1700.
    assert_eq!(d.rows.iter().filter(|r| r.sum_not_10000).count(), 8);
}

/// The skip and refusal paths the published fixtures never hit, on edited
/// copies: each skip names its reason, nothing is dropped.
#[test]
fn skips_and_refusals() {
    let d = day_mean_dir();
    let p = d.path();
    // An Accept on bracket 6 of a 6-bracket reveal.
    edit(p, "KDEN-2026-10-30-1500.revealed.json", |v| {
        v["payload"]["decision"]["Accept"]["bracket_idx"] = json!(6)
    });
    // A p_bp above 10000: skipped, not clamped.
    edit(p, "KATL-2026-10-30-1400.revealed.json", |v| {
        v["payload"]["brackets"][0]["p_bp"] = json!(10001)
    });
    // A void day (KMIA, 3 reveals) and an unsettled day (KMDW 10-30, 2).
    edit(p, "KMIA-2026-11-03-settlement.json", |v| {
        v["payload"]["outcome"] = json!("void")
    });
    std::fs::remove_file(p.join("receipts/KMDW-2026-10-30-settlement.json")).unwrap();
    // Three refusals on KATL 2026-10-30, two reasons.
    let base = std::fs::read_to_string(p.join("receipts/KATL-2026-10-30-settlement.json")).unwrap();
    for (i, code) in ["stale_input", "stale_input", "kill_switch"]
        .iter()
        .enumerate()
    {
        let mut v: Value = serde_json::from_str(&base).unwrap();
        v["payload_hash"] = json!(format!("0xrefused{i}"));
        v["payload"] = json!({
            "seq": 100 + i, "prev": null, "type": "wx.bet.refused",
            "station": "KATL", "climate_day": "2026-10-30",
            "slot_id": "KATL-2026-10-30-1800", "decision_time": "2026-10-30T23:00:00.000Z",
            "rule_id": code, "reason_code": code, "evidence_hash": "00",
        });
        std::fs::write(p.join(format!("receipts/refused-{i}.json")), v.to_string()).unwrap();
    }
    let dec = market::decisions(&Archive::load(p).unwrap());

    let reasons: Vec<(&str, &str)> = dec
        .skipped
        .iter()
        .map(|s| (s.slot_id.as_str(), s.reason.as_str()))
        .collect();
    assert_eq!(
        reasons,
        [
            (
                "KATL-2026-10-30-1400",
                "bracket p_bp 10001 > 10000: not scored"
            ),
            (
                "KDEN-2026-10-30-1500",
                "Accept bracket_idx 6 out of range (6 brackets): not scored"
            ),
            (
                "KMDW-2026-10-30-1400",
                "unsettled: no settlement lists this reveal"
            ),
            (
                "KMDW-2026-10-30-1500",
                "unsettled: no settlement lists this reveal"
            ),
            ("KMIA-2026-11-03-1400", "settlement outcome is void"),
            ("KMIA-2026-11-03-1500", "settlement outcome is void"),
            ("KMIA-2026-11-03-1600", "settlement outcome is void"),
        ]
    );
    assert_eq!(dec.rows.len(), 29 - 7);
    let katl = &dec.refused[&("KATL".to_string(), "2026-10-30".to_string())];
    assert_eq!(katl.get("stale_input"), Some(&2));
    assert_eq!(katl.get("kill_switch"), Some(&1));
    assert_eq!(dec.refused.len(), 1);
}

/// An Accept whose limit_cents is outside 1..=99 is skipped with a reason,
/// not scored with a wrong fee (R005: fee()'s ceiling assumes 1..=99).
#[test]
fn accept_limit_cents_out_of_range_skipped() {
    let d = day_mean_dir();
    let p = d.path();
    for (f, l) in [
        ("KDEN-2026-10-30-1500.revealed.json", 0),
        ("KDEN-2026-10-31-1500.revealed.json", 150),
    ] {
        edit(p, f, |v| {
            v["payload"]["decision"]["Accept"]["limit_cents"] = json!(l)
        });
    }
    let dec = market::decisions(&Archive::load(p).unwrap());
    let reasons: Vec<(&str, &str)> = dec
        .skipped
        .iter()
        .map(|s| (s.slot_id.as_str(), s.reason.as_str()))
        .collect();
    assert_eq!(
        reasons,
        [
            (
                "KDEN-2026-10-30-1500",
                "Accept limit_cents 0 outside 1..=99: not scored"
            ),
            (
                "KDEN-2026-10-31-1500",
                "Accept limit_cents 150 outside 1..=99: not scored"
            ),
        ]
    );
    assert_eq!(dec.rows.len(), 29 - 2);
    assert!(!dec
        .rows
        .iter()
        .any(|r| r.slot_id.starts_with("KDEN-2026-10-3") && r.slot_id.ends_with("-1500")));
}

// ---- aggregate (spec 051 FR-006–FR-009, T003) ----
//
// Expected numbers below come from an independent Python re-implementation
// of the same data rule and learn-0001 B3.2–B3.3 (the T003 task note,
// `gen.py N_A N_B`), never from this code's output.

/// A synthetic archive in the verifier layout, from the day-mean receipts as
/// templates (unsigned; `Archive::load` checks no signature). Stations KAAA
/// (`n_a` days) and KBBB (`n_b` days), climate dates 2026-10-01 onward, high
/// 61 °F so k = 1 of brackets [..=60, 61..=62, 63..]. Slot s of day t: ours
/// [a, 10000−2a, a] with a = base + 37·((7t + 3s) mod 11), base 1000 (KAAA,
/// Brier ours below the market's [3000, 4000, 3000] on every day) or 3900
/// (KBBB, above). Slot 1400 Reject; 1500 an Accept on even days (KAAA YES on
/// 1, wins; KBBB YES on 0, loses; 10 at 40¢, fee 2), else NoMarket; 1600
/// NoMarket, with no market_implied when t mod 4 = 0 (no_reference).
/// wx.bet.refused: KAAA on days 0 and 1, KBBB on day 0.
fn synth(n_a: usize, n_b: usize) -> tempfile::TempDir {
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/day-mean");
    let load = |f: &str| -> Value {
        serde_json::from_str(&std::fs::read_to_string(fx.join(f)).unwrap()).unwrap()
    };
    let reveal = load("KDEN-2026-10-30-1400.revealed.json");
    let settle = load("KDEN-2026-10-30-settlement.json");
    let d = tempfile::tempdir().unwrap();
    let rdir = d.path().join("receipts");
    std::fs::create_dir(&rdir).unwrap();
    let put = |name: String, v: &Value| std::fs::write(rdir.join(name), v.to_string()).unwrap();
    let hash = |n: usize| format!("0x{n:064x}");
    for (si, (st, n, base)) in [("KAAA", n_a, 1000u32), ("KBBB", n_b, 3900)]
        .into_iter()
        .enumerate()
    {
        for t in 0..n {
            let day = format!("2026-10-{:02}", t + 1);
            let mut refs = Vec::new();
            for (s, hhmm) in ["1400", "1500", "1600"].into_iter().enumerate() {
                let a = base + 37 * ((7 * t as u32 + 3 * s as u32) % 11);
                let h = hash(si * 1000 + t * 10 + s + 1);
                let slot = format!("{st}-{day}-{hhmm}");
                let mut v = reveal.clone();
                v["payload_hash"] = json!(h);
                let p = &mut v["payload"];
                p["station"] = json!(st);
                p["climate_day"] = json!(day);
                p["slot_id"] = json!(slot);
                p["brackets"] = json!([
                    {"lo": null, "hi": 60, "p_bp": a},
                    {"lo": 61, "hi": 62, "p_bp": 10000 - 2 * a},
                    {"lo": 63, "hi": null, "p_bp": a},
                ]);
                p["market_implied"]["bracket_p_bp"] = json!([
                    {"ticker": "T60", "p_bp": 3000},
                    {"ticker": "B61.5", "p_bp": 4000},
                    {"ticker": "T63", "p_bp": 3000},
                ]);
                p["decision"] = match s {
                    0 => json!({"Reject": {"rule_id": "calibration_not_passed",
                                           "reason_code": "calibration_not_passed"}}),
                    1 if t % 2 == 0 => json!({"Accept": {
                        "side": "yes", "bracket_idx": if si == 0 { 1 } else { 0 },
                        "limit_cents": 40, "count": 10, "fee_cents": 2,
                        "edge_bp": 100, "kelly_bp": 100, "cap_binding": false}}),
                    _ => json!("NoMarket"),
                };
                if s == 2 && t % 4 == 0 {
                    p.as_object_mut().unwrap().remove("market_implied");
                }
                put(format!("{slot}.revealed.json"), &v);
                refs.push(h);
            }
            let mut v = settle.clone();
            v["payload_hash"] = json!(hash(1_000_000 + si * 1000 + t));
            let p = &mut v["payload"];
            p["station"] = json!(st);
            p["climate_day"] = json!(day);
            p["observed_high_f"] = json!(61);
            p["reveal_refs"] = json!(refs);
            put(format!("{st}-{day}-settlement.json"), &v);
        }
    }
    for (i, (st, t)) in [("KAAA", 0), ("KAAA", 1), ("KBBB", 0)]
        .into_iter()
        .enumerate()
    {
        let day = format!("2026-10-{:02}", t + 1);
        let mut v = settle.clone();
        v["payload_hash"] = json!(hash(2_000_000 + i));
        v["payload"] = json!({
            "seq": 900 + i, "prev": null, "type": "wx.bet.refused",
            "station": st, "climate_day": day, "slot_id": format!("{st}-{day}-1800"),
            "decision_time": "2026-10-01T23:00:00.000Z",
            "rule_id": "stale_input", "reason_code": "stale_input", "evidence_hash": "00",
        });
        put(format!("refused-{i}.json"), &v);
    }
    std::fs::write(d.path().join("manifest.json"), "[]").unwrap();
    std::fs::write(d.path().join("ledger.json"), r#"{"net_cents":0}"#).unwrap();
    d
}

fn aggregate_of(d: &tempfile::TempDir) -> market::Aggregates {
    market::aggregate(&market::decisions(&Archive::load(d.path()).unwrap()))
}

const NO_EDGE_MKT: &str =
    "NO EDGE: the market's Brier was lower (95% interval of ours - market above 0)";
const NO_DIFF: &str = "NO EDGE: no Brier difference shown at 95%";
/// GATE 0 Q1 as amended (R002): D3's floor, verbatim.
const NOT_PUBLISHED: &str = "not published: under 20 station-days";
/// spec.md FR-008, verbatim.
const FIXED: &str = "A past score, not the learning-loop verdict (learn-0001 needs 100 \
                     station-days over 40 dates) and not advice to bet.";

/// FR-008 closed list (plus D3's not-published line), and no banned word.
fn assert_closed_list(g: &market::Group) {
    let banned = [
        "allow",
        "deny",
        "permit",
        "trust",
        "buy",
        "sell",
        "should",
        "recommend",
    ];
    for l in &g.result {
        let lc = l.to_lowercase();
        assert!(!banned.iter().any(|b| lc.contains(b)), "{l}");
    }
    match g.result.as_slice() {
        [l] if l == NO_EDGE_MKT || l == NO_DIFF || l == NOT_PUBLISHED => {}
        [l, f] if l == "OURS LOWER BRIER AT 95%" && f == FIXED => {}
        r => panic!("not in FR-008's list: {r:?}"),
    }
}

#[test]
fn aggregate_synthetic() {
    let d = synth(20, 20);
    let ag = aggregate_of(&d);
    let names: Vec<_> = ag.stations.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, ["KAAA", "KBBB"]);
    assert_eq!(ag.all.name, "ALL");
    assert_eq!(market::OURS_LOWER_NOTE, FIXED);

    // (group, n_units, n_blocks, n_decisions, ours, mkt, diff, lo95, hi95,
    //  seed, bets, wins, win_pct, abstains, refused, no_reference, agent, taker1)
    // from `python3 -I gen.py 20 20`.
    let want = [
        (
            &ag.stations[0],
            20,
            20,
            60,
            84859,
            540000,
            -455141,
            -459028,
            -451371,
            "0b65c0af2f1db4ee245a6e4ca764490f2f6368c1bcd1fa7439dde08c7e9dc7b8",
            10,
            10,
            Some(100),
            50,
            2,
            5,
            5980,
            580,
        ),
        (
            &ag.stations[1],
            20,
            20,
            60,
            1001303,
            540000,
            461303,
            448247,
            474311,
            "568fff4c6c57cd8cb4e3941e7bec23ef5be66acfc4215e36d6d31b2bc619b3dc",
            10,
            0,
            Some(0),
            50,
            1,
            5,
            -4020,
            -420,
        ),
        (
            &ag.all,
            40,
            20,
            120,
            543081,
            540000,
            3081,
            -5324,
            11798,
            "c1034ca740fe9cb3818b39f0a0af00febb7faed03be7422763e90b6eb7627f07",
            20,
            10,
            Some(50),
            100,
            3,
            10,
            1960,
            160,
        ),
    ];
    for (g, nu, nb, nd, o, m, df, lo, hi, seed, bets, wins, pct, ab, rf, nr, pa, pt) in want {
        assert_closed_list(g);
        assert_eq!(
            (g.n_units, g.n_blocks, g.n_decisions),
            (nu, nb, nd),
            "{}",
            g.name
        );
        let s = g.stats.as_ref().unwrap();
        assert_eq!(
            (
                s.mean_brier_ours_micro,
                s.mean_brier_mkt_micro,
                s.mean_brier_diff_micro
            ),
            (o, m, df),
            "{}",
            g.name
        );
        assert_eq!(
            (s.brier_diff_lo95_micro, s.brier_diff_hi95_micro),
            (lo, hi),
            "{}",
            g.name
        );
        assert_eq!(s.seed, seed, "{}", g.name);
        assert_eq!(
            (
                s.bets,
                s.wins,
                s.win_pct,
                s.abstains,
                s.refused,
                s.no_reference
            ),
            (bets, wins, pct, ab, rf, nr),
            "{}",
            g.name
        );
        assert_eq!(
            (s.pnl_agent_fill_cents, s.pnl_taker1_cents),
            (pa, pt),
            "{}",
            g.name
        );
    }
    // KAAA: hi95 < 0; KBBB: lo95 > 0; ALL: the interval holds 0.
    assert_eq!(ag.stations[0].result, ["OURS LOWER BRIER AT 95%", FIXED]);
    assert_eq!(ag.stations[1].result, [NO_EDGE_MKT]);
    assert_eq!(ag.all.result, [NO_DIFF]);
}

#[test]
fn aggregate_19_units_too_few() {
    let ag = aggregate_of(&synth(19, 20));
    let a = &ag.stations[0];
    assert_eq!((a.n_units, a.n_blocks, a.n_decisions), (19, 19, 57));
    assert_eq!(a.result, [NOT_PUBLISHED]);
    assert!(a.stats.is_none());
    // The other station still prints (python3 -I gen.py 19 20); ALL is
    // withheld (R003): ALL - KBBB would be KAAA.
    assert_eq!(ag.stations[1].result, [NO_EDGE_MKT]);
    assert!(ag.stations[1].stats.is_some());
    assert!(ag.all.stats.is_none());
    assert_eq!(ag.all.result, [NOT_PUBLISHED]);
}

/// R003: with KAAA under the floor, the public output has no ALL count or
/// stat, text or JSON, so ALL - KBBB cannot be formed.
#[test]
fn vs_market_19_20_withholds_all() {
    let d = synth(19, 20);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_wx-receipt-verify"))
        .arg("vs-market")
        .arg(d.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let s = String::from_utf8(out.stdout).unwrap();
    let a = s.find("ALL").unwrap();
    let block = &s[a..s.find("\nJSON ").unwrap()];
    assert_eq!(block, format!("ALL\n  {NOT_PUBLISHED}\n"));
    let last = s.lines().last().unwrap();
    let j: Value = serde_json::from_str(last.strip_prefix("JSON ").unwrap()).unwrap();
    assert_eq!(j["all"], json!({"name": "ALL", "result": [NOT_PUBLISHED]}));
    // KBBB still publishes.
    assert!(j["stations"][1]["stats"].is_object());
}

/// R003: when every station clears 20, ALL is published as before
/// (python3 -I gen.py 20 20), in text and JSON.
#[test]
fn vs_market_all_published_when_every_station_clears() {
    let d = synth(20, 20);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_wx-receipt-verify"))
        .arg("vs-market")
        .arg(d.path())
        .output()
        .unwrap();
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(
        s.contains("ALL n_units=40 n_blocks=20 n_decisions=120\n"),
        "{s}"
    );
    let last = s.lines().last().unwrap();
    let j: Value = serde_json::from_str(last.strip_prefix("JSON ").unwrap()).unwrap();
    assert_eq!(j["all"]["n_units"], 40);
    assert_eq!(j["all"]["stats"]["mean_brier_diff_micro"], 3081);
    assert_eq!(j["all"]["result"], json!([NO_DIFF]));
}

#[test]
fn aggregate_day_mean_too_few() {
    let (_d, a) = day_mean_archive();
    let ag = market::aggregate(&market::decisions(&a));
    assert_eq!(ag.stations.len(), 4);
    for g in ag.stations.iter().chain([&ag.all]) {
        assert_closed_list(g);
        assert!(g.stats.is_none(), "{}", g.name);
        assert_eq!(g.result, [NOT_PUBLISHED]);
    }
    // 8 station-days, each with at least one reveal carrying market_implied.
    assert_eq!((ag.all.n_units, ag.all.n_decisions), (8, 29));
}

/// learn-0001 B3.3 step 4, pinned for the all-zero seed:
/// python3 -c 'import hashlib,struct; h=hashlib.sha256(bytes(32)+struct.pack(">Q",0)).digest(); print([struct.unpack(">Q",h[i:i+8])[0] for i in (0,8,16,24)], struct.unpack(">Q",hashlib.sha256(bytes(32)+struct.pack(">Q",1)).digest()[:8])[0])'
/// → [3185397464471143308, 6538991910595841187, 15205980645323908593, 2159107802372198891] 639513788490492620
#[test]
fn draws_counter_mode_pin() {
    let d: Vec<u64> = market::draws([0; 32]).take(5).collect();
    assert_eq!(
        d,
        [
            3185397464471143308,
            6538991910595841187,
            15205980645323908593,
            2159107802372198891,
            639513788490492620
        ]
    );
}

/// One block only: every resample is that block, so lo95 = hi95 = the mean.
#[test]
fn bootstrap_one_block() {
    assert_eq!(market::bootstrap(&[7; 32], &[(-1001, 3)]), (-334, -334));
}

/// Run `vs-market <dir>` (T004, FR-010) and assert stdout equals
/// `golden/<case>.txt` byte for byte, the temp path replaced by `<DIR>`;
/// `WX_GOLDEN_WRITE=1` writes the golden instead (as
/// `wx-receipt/tests/cli_parity.rs` `golden`). Returns the stdout.
fn vs_market_golden(case: &str, dir: &Path) -> String {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_wx-receipt-verify"))
        .arg("vs-market")
        .arg(dir)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    let stdout = String::from_utf8(out.stdout)
        .unwrap()
        .replace(&dir.display().to_string(), "<DIR>");
    let g = format!("{}/tests/golden/{case}.txt", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("WX_GOLDEN_WRITE").is_some() {
        std::fs::write(&g, &stdout).unwrap();
    }
    assert_eq!(
        stdout,
        std::fs::read_to_string(&g).unwrap(),
        "golden {case}"
    );
    stdout
}

/// FR-008's banned words on every line, the `JSON ` last line, and rule 2
/// (FR-011): no JSON member name that names market data.
fn assert_rule2(stdout: &str) {
    let banned = [
        "allow",
        "deny",
        "permit",
        "trust",
        "buy",
        "sell",
        "should",
        "recommend",
    ];
    for l in stdout.lines() {
        let lc = l.to_lowercase();
        assert!(!banned.iter().any(|b| lc.contains(b)), "banned word: {l}");
    }
    let last = stdout.lines().last().unwrap();
    let j: Value = serde_json::from_str(last.strip_prefix("JSON ").expect(last)).unwrap();
    fn names(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => m.iter().for_each(|(k, v)| {
                out.push(k.clone());
                names(v, out);
            }),
            Value::Array(a) => a.iter().for_each(|v| names(v, out)),
            _ => {}
        }
    }
    let mut keys = Vec::new();
    names(&j, &mut keys);
    assert!(!keys.is_empty());
    let market = ["ticker", "price", "ask", "bid", "size", "book", "limit"];
    for k in &keys {
        assert!(!market.iter().any(|m| k.contains(m)), "member name {k}");
    }
}

#[test]
fn vs_market_golden_day_mean() {
    let d = day_mean_dir();
    let s = vs_market_golden("vs-market-day-mean", d.path());
    assert_rule2(&s);
    assert_no_decision_rows(&s);
    // Every block (4 stations + ALL) is under 20 station-days.
    assert_eq!(s.matches(&format!("  {NOT_PUBLISHED}\n")).count(), 5);
    // ALL prints no counts without stats (R003).
    assert!(s.contains(&format!("ALL\n  {NOT_PUBLISHED}\n")));
    assert!(!s.contains("mean_brier"));
}

/// GATE 0 Q1 as amended (R002): no per-decision row, `SKIP` row or
/// per-station-day refusal in the public output, text or JSON.
fn assert_no_decision_rows(stdout: &str) {
    // Row field names, as the old table header and the row JSON spelled them
    // (`mean_brier_mkt_micro` is an aggregate and stays).
    let row = [
        " brier_mkt_micro",
        " diff_micro",
        "\"brier_mkt_micro\"",
        "\"diff_micro\"",
        "slot_id",
        "SKIP ",
        "\"decisions\"",
        "\"skipped\"",
        "\"refused\":[",
    ];
    for bad in row {
        assert!(!stdout.contains(bad), "{bad} in public output");
    }
}

/// Both sides of D3's floor in the public output: station KAAA with 19
/// station-days prints its count and the not-published line, no mean and no
/// interval; with 20 it prints the aggregates.
#[test]
fn vs_market_d3_floor_19_and_20() {
    let run = |d: &tempfile::TempDir| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_wx-receipt-verify"))
            .arg("vs-market")
            .arg(d.path())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        let s = String::from_utf8(out.stdout).unwrap();
        assert_no_decision_rows(&s);
        // The KAAA block: its header line up to the next block's.
        let a = s.find("KAAA ").unwrap();
        let b = s.find("KBBB ").unwrap();
        s[a..b].to_string()
    };
    let d19 = synth(19, 20);
    let k19 = run(&d19);
    assert_eq!(
        k19,
        format!("KAAA n_units=19 n_blocks=19 n_decisions=57\n  {NOT_PUBLISHED}\n")
    );
    let d20 = synth(20, 20);
    let k20 = run(&d20);
    assert!(k20.starts_with("KAAA n_units=20 "), "{k20}");
    assert!(k20.contains("mean_brier_diff_micro=-455141 "), "{k20}");
    assert!(
        k20.contains("brier_diff_lo95_micro=-459028 brier_diff_hi95_micro=-451371 "),
        "{k20}"
    );
    assert!(!k20.contains(NOT_PUBLISHED));
}

#[test]
fn vs_market_golden_synthetic() {
    let d = synth(20, 20);
    let s = vs_market_golden("vs-market-synthetic", d.path());
    assert_rule2(&s);
    assert_no_decision_rows(&s);
    assert!(s.contains("OURS LOWER BRIER AT 95%"));
    assert!(s.contains(NO_EDGE_MKT));
}

#[test]
fn vs_market_unreadable_dir_exits_2() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_wx-receipt-verify"))
        .args(["vs-market", "/nonexistent/wx-vs-market"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}
