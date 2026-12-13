//! Scoring arithmetic of tm-crawl ADR learn-0001 (B1, B2): Brier in
//! millionths and paper P&L in cents. Integers only, so two implementations
//! of the ADR agree to the last digit.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::score::{hit, Skipped};
use crate::verify::Archive;
use crate::{Body, Decision, Outcome, Side};

/// Floor division (rounds toward −∞, not toward zero as `/` does), the
/// `fdiv` learn-0001 B1.1 names. `n` must be positive.
pub fn fdiv(a: i64, n: i64) -> i64 {
    a.div_euclid(n)
}

/// Multi-outcome Brier score in millionths, learn-0001 B1.1:
/// `fdiv(S, 100)` with `S = sum((p_bp - 10000*o)^2)`, o = 1 at outcome `k`.
/// Vectors in learn-0001 B1.3.
pub fn brier_micro(p_bp: &[u32], k: usize) -> i64 {
    let s: i64 = p_bp
        .iter()
        .enumerate()
        .map(|(i, &p)| {
            let d = i64::from(p) - if i == k { 10000 } else { 0 };
            d * d
        })
        .sum();
    fdiv(s, 100)
}

/// Taker fee in cents for `n` contracts at `c` cents, learn-0001 B2.1:
/// ceil(7·n·c·(100−c)/10000). The numerator is never negative for c in
/// 1..=99, so ceil is `(x + 9999) / 10000`.
pub fn fee(n: i64, c: i64) -> i64 {
    (7 * n * c * (100 - c) + 9999) / 10000
}

/// learn-0001 B2.2: `pay` is 100 when the recommended side wins (yes and
/// k = j, or no and k ≠ j), else 0.
fn pay(side: Side, j: usize, k: usize) -> i64 {
    if (side == Side::Yes) == (k == j) {
        100
    } else {
        0
    }
}

/// `paper_pnl_cents` under `agent-fill`, learn-0001 B2.2:
/// count × (pay − limit_cents) − fee_cents, with the decision's `fee_cents` (the
/// gate's per-level sum on the reveal's `Accept`). Since spec 043 (#93) the fee the
/// bet books is `fills[].fee_cents` on the bet reveal, which can differ from it by a
/// cent or two on a multi-level walk (vectors.md V5: 33 here, 35 booked), so this sum
/// can differ from the settlements' net by that much (Fable r1 low on #101).
/// `j` is `recommend.outcome_index`, `k` the settled index.
pub fn pnl_agent_fill(
    side: Side,
    j: usize,
    k: usize,
    count: i64,
    limit_cents: i64,
    fee_cents: i64,
) -> i64 {
    count * (pay(side, j, k) - limit_cents) - fee_cents
}

/// `paper_pnl_cents` under `taker-1`, learn-0001 B2.2:
/// pay − c − fee(1, c), c = `recommend.limit_cents`.
pub fn pnl_taker1(side: Side, j: usize, k: usize, limit_cents: i64) -> i64 {
    pay(side, j, k) - limit_cents - fee(1, limit_cents)
}

/// One settled forecast reveal scored as a decision (spec 051 FR-002–FR-005).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DecisionRow {
    pub station: String,
    pub climate_day: String,
    pub slot_id: String,
    /// The reveal's `payload_hash` as signed ("0x"-prefixed).
    pub payload_hash: String,
    /// `bet` for `Accept`, `abstain` for `Reject` and `NoMarket`.
    pub action: &'static str,
    /// The `Reject`'s `reason_code`; None for `Accept` and `NoMarket`.
    pub reason_code: Option<String>,
    /// Set for a bet only.
    pub side: Option<Side>,
    pub won: Option<bool>,
    pub brier_ours_micro: i64,
    /// None when the reveal has no `market_implied` or its bracket list is
    /// not the length of ours: `no_reference`, never in a difference.
    pub brier_mkt_micro: Option<i64>,
    /// ours − market; negative is good.
    pub diff_micro: Option<i64>,
    /// 0 for an abstain under both rules.
    pub pnl_agent_fill_cents: i64,
    pub pnl_taker1_cents: i64,
    /// Our `p_bp` do not sum to exactly 10000 (scored as published).
    pub sum_not_10000: bool,
}

/// Every decision, skip and refusal in an archive.
#[derive(Debug, Default)]
pub struct Decisions {
    /// Sorted by station, climate_day, slot_id.
    pub rows: Vec<DecisionRow>,
    /// Reveals that cannot be scored, each with its reason, same order.
    pub skipped: Vec<Skipped>,
    /// `wx.bet.refused` count per (station, climate_day), by `reason_code`.
    pub refused: BTreeMap<(String, String), BTreeMap<String, u32>>,
}

/// The decisions of `a` (FR-002): each `wx.forecast.reveal` listed by a
/// settlement that has `observed_high_f` and is not void, scored ours vs the
/// market (FR-003, FR-004) with paper P&L (FR-005). Trusts the files, like
/// `score`: run `verify` first.
pub fn decisions(a: &Archive) -> Decisions {
    // reveal payload_hash -> the first settlement that lists it (as score does).
    let mut settled = BTreeMap::new();
    for rec in &a.receipts {
        if let Body::Settlement(s) = &rec.payload.body {
            for rf in &s.reveal_refs {
                settled.entry(rf.as_str()).or_insert(s);
            }
        }
    }
    let mut out = Decisions::default();
    for rec in &a.receipts {
        let fr = match &rec.payload.body {
            Body::ForecastReveal(fr) => fr,
            Body::BetRefused(r) => {
                *out.refused
                    .entry((r.station.clone(), r.climate_day.clone()))
                    .or_default()
                    .entry(r.reason_code.clone())
                    .or_default() += 1;
                continue;
            }
            _ => continue,
        };
        match decision_row(fr, &rec.hash, settled.get(rec.hash.as_str()).copied()) {
            Ok(r) => out.rows.push(r),
            Err(reason) => out.skipped.push(Skipped {
                station: fr.station.clone(),
                climate_day: fr.climate_day.clone(),
                slot_id: fr.slot_id.clone(),
                reason,
            }),
        }
    }
    let key = |s: &str, d: &str, id: &str| (s.to_string(), d.to_string(), id.to_string());
    out.rows
        .sort_by_key(|r| key(&r.station, &r.climate_day, &r.slot_id));
    out.skipped
        .sort_by_key(|r| key(&r.station, &r.climate_day, &r.slot_id));
    out
}

/// One reveal's row, or the reason it is skipped.
fn decision_row(
    fr: &crate::ForecastReveal,
    hash: &str,
    s: Option<&crate::Settlement>,
) -> Result<DecisionRow, String> {
    let s = s.ok_or("unsettled: no settlement lists this reveal")?;
    if s.outcome == Outcome::Void {
        return Err("settlement outcome is void".into());
    }
    let t = s
        .observed_high_f
        .ok_or("settlement has no observed_high_f (TWC)")?;
    let ours: Vec<u32> = fr.brackets.iter().map(|b| b.p_bp).collect();
    let mkt: Option<Vec<u32>> = fr
        .market_implied
        .as_deref()
        .map(|m| m.bracket_p_bp.iter().map(|b| b.p_bp).collect());
    // A p_bp above 10000 is not a probability: refused, not clamped.
    if let Some(p) = ours.iter().find(|&&p| p > 10000) {
        return Err(format!("bracket p_bp {p} > 10000: not scored"));
    }
    if let Some(p) = mkt.iter().flatten().find(|&&p| p > 10000) {
        return Err(format!("market bracket p_bp {p} > 10000: not scored"));
    }
    let k = hit(fr, t).ok_or("no bracket contains observed_high_f: not scored")? as usize;
    let brier_ours_micro = brier_micro(&ours, k);
    // The market's i-th entry is our i-th bracket only when both lists come
    // from one market list in one order, i.e. have equal length (FR-004).
    let brier_mkt_micro = mkt
        .filter(|m| m.len() == ours.len())
        .map(|m| brier_micro(&m, k));
    let (action, reason_code, side, won, agent, taker) = match &fr.decision {
        Decision::Accept {
            side,
            bracket_idx,
            limit_cents,
            count,
            fee_cents,
            ..
        } => {
            let j = *bracket_idx as usize;
            if j >= ours.len() {
                return Err(format!(
                    "Accept bracket_idx {j} out of range ({} brackets): not scored",
                    ours.len()
                ));
            }
            // fee()'s ceiling is only right for 1..=99: refuse, don't misprice.
            if !(1..=99).contains(limit_cents) {
                return Err(format!(
                    "Accept limit_cents {limit_cents} outside 1..=99: not scored"
                ));
            }
            let (c, l, f) = (
                i64::from(*count),
                i64::from(*limit_cents),
                i64::from(*fee_cents),
            );
            (
                "bet",
                None,
                Some(*side),
                Some(pay(*side, j, k) == 100),
                pnl_agent_fill(*side, j, k, c, l, f),
                pnl_taker1(*side, j, k, l),
            )
        }
        Decision::Reject { reason_code, .. } => {
            ("abstain", Some(reason_code.clone()), None, None, 0, 0)
        }
        Decision::NoMarket => ("abstain", None, None, None, 0, 0),
    };
    Ok(DecisionRow {
        station: fr.station.clone(),
        climate_day: fr.climate_day.clone(),
        slot_id: fr.slot_id.clone(),
        payload_hash: hash.to_string(),
        action,
        reason_code,
        side,
        won,
        brier_ours_micro,
        brier_mkt_micro,
        diff_micro: brier_mkt_micro.map(|m| brier_ours_micro - m),
        pnl_agent_fill_cents: agent,
        pnl_taker1_cents: taker,
        sum_not_10000: ours.iter().sum::<u32>() != 10000,
    })
}

/// FR-008's fixed sentence, printed after `OURS LOWER BRIER AT 95%`.
pub const OURS_LOWER_NOTE: &str =
    "A past score, not the learning-loop verdict (learn-0001 needs 100 \
                                   station-days over 40 dates) and not advice to bet.";

/// D3 (learn-0001 "Decisions in force"): no aggregate under 20 station-days.
const D3_MIN_UNITS: u64 = 20;

/// The result line of a group under D3's floor; its count is `n_units`.
pub const NOT_PUBLISHED: &str = "not published: under 20 station-days";

/// learn-0001 B3.3 step 2, fixed in version 1.
const RESAMPLES: usize = 10000;

/// One output block: a station, or `ALL` (spec 051 FR-006–FR-009).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Group {
    pub name: String,
    /// Station-days with at least one decision that has a reference.
    pub n_units: u64,
    /// Distinct climate dates of those units.
    pub n_blocks: u64,
    /// Every decision row of the group, with or without a reference.
    pub n_decisions: u64,
    /// The FR-008 result line, then its fixed sentence when it has one; or
    /// [`NOT_PUBLISHED`] under D3's floor.
    pub result: Vec<String>,
    /// None under the D3 floor: only the counts above are printed.
    pub stats: Option<Stats>,
}

/// A group's aggregates (learn-0001 B3.2–B3.3), all integers.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Stats {
    pub mean_brier_ours_micro: i64,
    pub mean_brier_mkt_micro: i64,
    /// ours − market; negative is good.
    pub mean_brier_diff_micro: i64,
    pub brier_diff_lo95_micro: i64,
    pub brier_diff_hi95_micro: i64,
    /// The bootstrap seed, 64 lowercase hex.
    pub seed: String,
    /// `Accept` rows.
    pub bets: u64,
    pub wins: u64,
    /// floor(100 · wins / bets); None with no bet.
    pub win_pct: Option<u64>,
    /// `Reject` and `NoMarket` rows.
    pub abstains: u64,
    /// `wx.bet.refused` receipts: no decision row, counted apart.
    pub refused: u64,
    pub no_reference: u64,
    pub pnl_agent_fill_cents: i64,
    pub pnl_taker1_cents: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Aggregates {
    /// Sorted by station.
    pub stations: Vec<Group>,
    pub all: Group,
}

/// Per-station and overall aggregates of `d` (FR-006–FR-009).
///
/// Complementary suppression (review R003): when any station is under D3's
/// floor, `ALL` is withheld too (stats None, the not-published line), and
/// `render` then prints no `ALL` counts. Else `ALL` minus the published
/// stations would give the withheld station's numbers by subtraction.
pub fn aggregate(d: &Decisions) -> Aggregates {
    let names: BTreeSet<&str> = d
        .rows
        .iter()
        .map(|r| r.station.as_str())
        .chain(d.refused.keys().map(|(s, _)| s.as_str()))
        .collect();
    let stations: Vec<Group> = names.iter().map(|&n| group(n, d, |s| s == n)).collect();
    let mut all = group("ALL", d, |_| true);
    if stations.iter().any(|g| g.n_units < D3_MIN_UNITS) {
        all.stats = None;
        all.result = vec![NOT_PUBLISHED.into()];
    }
    Aggregates { stations, all }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, b).as_ref());
    out
}

/// The draws of learn-0001 B3.3 step 4: output block i = SHA-256(seed ‖ i as
/// 8 bytes BE), read as four BE u64 in order, none skipped.
pub fn draws(seed: [u8; 32]) -> impl Iterator<Item = u64> {
    (0u64..).flat_map(move |i| {
        let mut m = [0u8; 40];
        m[..32].copy_from_slice(&seed);
        m[32..].copy_from_slice(&i.to_be_bytes());
        let h = sha256(&m);
        (0..4).map(move |j| u64::from_be_bytes(h[j * 8..j * 8 + 8].try_into().unwrap()))
    })
}

/// learn-0001 B3.3 steps 5–6 over blocks `(D_b, C_b)` sorted by date:
/// (s[250], s[9749]) of 10000 sorted resample values. `blocks` is not empty.
pub fn bootstrap(seed: &[u8; 32], blocks: &[(i64, i64)]) -> (i64, i64) {
    let m = blocks.len() as u64;
    let mut g = draws(*seed);
    let mut s: Vec<i64> = (0..RESAMPLES)
        .map(|_| {
            let (mut dsum, mut csum) = (0, 0);
            for _ in 0..m {
                // ponytail: x mod M favours low indexes by under M / 2^64
                // (learn-0001 B3.3 step 5); kept because it is the ADR's rule.
                let (db, cb) = blocks[(g.next().unwrap() % m) as usize];
                dsum += db;
                csum += cb;
            }
            fdiv(dsum, csum)
        })
        .collect();
    s.sort_unstable();
    (s[250], s[9749])
}

/// One output block over the rows and refusals of the stations `keep` takes.
fn group(name: &str, d: &Decisions, keep: impl Fn(&str) -> bool) -> Group {
    let rows: Vec<&DecisionRow> = d.rows.iter().filter(|r| keep(&r.station)).collect();
    // (climate_day, station) -> [Σ ours, Σ market, Σ diff, n_u] over the
    // decisions with a reference (B3.2); the payload hashes feed the seed.
    let mut units: BTreeMap<(&str, &str), [i64; 4]> = BTreeMap::new();
    let mut hashes = Vec::new();
    for r in &rows {
        if let (Some(m), Some(df)) = (r.brier_mkt_micro, r.diff_micro) {
            let u = units.entry((&r.climate_day, &r.station)).or_default();
            u[0] += r.brier_ours_micro;
            u[1] += m;
            u[2] += df;
            u[3] += 1;
            let h = r.payload_hash.strip_prefix("0x").unwrap_or(&r.payload_hash);
            hashes.push(h.to_ascii_lowercase());
        }
    }
    // Block b (B3.3 step 1): D_b = Σ d_u, C_b = its unit count, by date.
    let mut blocks: BTreeMap<&str, (i64, i64)> = BTreeMap::new();
    for (&(day, _), u) in &units {
        let b = blocks.entry(day).or_default();
        b.0 += fdiv(u[2], u[3]);
        b.1 += 1;
    }
    let n = units.len() as i64;
    let mut g = Group {
        name: name.to_string(),
        n_units: n as u64,
        n_blocks: blocks.len() as u64,
        n_decisions: rows.len() as u64,
        result: vec![NOT_PUBLISHED.into()],
        stats: None,
    };
    if g.n_units < D3_MIN_UNITS {
        return g;
    }
    let mean = |i: usize| fdiv(units.values().map(|u| fdiv(u[i], u[3])).sum(), n);
    hashes.sort();
    let root = hex::encode(sha256(hashes.join("\n").as_bytes()));
    let seed = sha256(format!("learn-0001/bootstrap/1:{root}").as_bytes());
    let (lo, hi) = bootstrap(&seed, &blocks.into_values().collect::<Vec<_>>());
    g.result = if lo > 0 {
        vec!["NO EDGE: the market's Brier was lower (95% interval of ours - market above 0)".into()]
    } else if hi < 0 {
        vec!["OURS LOWER BRIER AT 95%".into(), OURS_LOWER_NOTE.into()]
    } else {
        vec!["NO EDGE: no Brier difference shown at 95%".into()]
    };
    let count = |f: &dyn Fn(&DecisionRow) -> bool| rows.iter().filter(|r| f(r)).count() as u64;
    let bets = count(&|r| r.action == "bet");
    let wins = count(&|r| r.won == Some(true));
    g.stats = Some(Stats {
        mean_brier_ours_micro: mean(0),
        mean_brier_mkt_micro: mean(1),
        mean_brier_diff_micro: mean(2),
        brier_diff_lo95_micro: lo,
        brier_diff_hi95_micro: hi,
        seed: hex::encode(seed),
        bets,
        wins,
        win_pct: (bets > 0).then(|| wins * 100 / bets),
        abstains: count(&|r| r.action == "abstain"),
        refused: d
            .refused
            .iter()
            .filter(|((s, _), _)| keep(s))
            .flat_map(|(_, m)| m.values())
            .map(|&c| u64::from(c))
            .sum(),
        no_reference: count(&|r| r.brier_mkt_micro.is_none()),
        pnl_agent_fill_cents: rows.iter().map(|r| r.pnl_agent_fill_cents).sum(),
        pnl_taker1_cents: rows.iter().map(|r| r.pnl_taker1_cents).sum(),
    });
    g
}

/// `Option` as printed in the table: the value, or `-` for none.
fn opt(v: Option<impl std::fmt::Display>) -> String {
    v.map_or("-".into(), |v| v.to_string())
}

/// One aggregate block of the table: the counts line, the stats lines when
/// the group clears D3, then its result line(s).
fn render_group(g: &Group) -> String {
    let mut s = format!(
        "{} n_units={} n_blocks={} n_decisions={}\n",
        g.name, g.n_units, g.n_blocks, g.n_decisions
    );
    if let Some(t) = &g.stats {
        s += &format!(
            "  mean_brier_ours_micro={} mean_brier_mkt_micro={} mean_brier_diff_micro={} \
             brier_diff_lo95_micro={} brier_diff_hi95_micro={} seed={}\n",
            t.mean_brier_ours_micro,
            t.mean_brier_mkt_micro,
            t.mean_brier_diff_micro,
            t.brier_diff_lo95_micro,
            t.brier_diff_hi95_micro,
            t.seed
        );
        s += &format!(
            "  bets={} wins={} win_pct={} abstains={} refused={} no_reference={} \
             pnl_agent_fill_cents={} pnl_taker1_cents={}\n",
            t.bets,
            t.wins,
            opt(t.win_pct),
            t.abstains,
            t.refused,
            t.no_reference,
            t.pnl_agent_fill_cents,
            t.pnl_taker1_cents
        );
    }
    for l in &g.result {
        s += &format!("  {l}\n");
    }
    s
}

/// The public `vs-market` stdout: the per-station blocks, `ALL`, a blank
/// line, then `JSON {…}` as the last line with the same numbers
/// (`… | tail -1 | cut -c6-`). Aggregates only, and only at D3's 20
/// station-days (GATE 0 Q1 as amended after review R002): decision rows,
/// `SKIP` rows and per-station-day refusals stay private-market, in
/// `decisions` only. Rule 2 (FR-011): only our numbers and the published
/// market_implied probabilities' Brier, never a ticker, price or book field.
pub fn render(d: &Decisions) -> String {
    let ag = aggregate(d);
    let mut s = String::new();
    for g in &ag.stations {
        s += &render_group(g);
    }
    // `ALL` prints its counts only with its stats (R003, see `aggregate`).
    // Without stats it is withheld, or every station is under the floor
    // and their printed counts already sum to it, so nothing is lost.
    let all = if ag.all.stats.is_some() {
        s += &render_group(&ag.all);
        serde_json::to_value(&ag.all).unwrap()
    } else {
        s += "ALL\n";
        for l in &ag.all.result {
            s += &format!("  {l}\n");
        }
        serde_json::json!({"name": "ALL", "result": ag.all.result})
    };
    let j = serde_json::json!({
        "stations": ag.stations,
        "all": all,
    });
    s + &format!("\nJSON {j}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brier_micro_b1_3_vectors() {
        assert_eq!(brier_micro(&[3333, 6667], 1), 222177);
        assert_eq!(brier_micro(&[0, 500, 2500, 4000, 2500, 500], 0), 1290000);
        assert_eq!(brier_micro(&[548, 7382, 627, 698, 506, 239], 4), 1458677);
    }

    #[test]
    fn fdiv_floors() {
        assert_eq!(fdiv(-7, 2), -4);
        assert_eq!(fdiv(7, 2), 3);
    }

    #[test]
    fn fee_b2_1() {
        assert_eq!(fee(1, 18), 2);
    }

    #[test]
    fn pnl_b2_2_example() {
        assert_eq!(pnl_agent_fill(Side::No, 4, 4, 53, 18, 55), -1009);
        assert_eq!(pnl_taker1(Side::No, 4, 4, 18), -20);
    }
}
