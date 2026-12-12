//! Conformance with the other Receipt v1.0 implementations: crawl-record
//! (a committed vector) and the JS reference verifier (`~/receipt-verify`).
//! A child module rather than `tests/*.rs` so it can reach the private
//! `signing_bytes` without widening the public API.
//!
//! The vector was made once with crawl-record's `Signer::from_seed([7u8; 32])`
//! and `to_receipt`; `signing_bytes_jcs` is crawl-record's `jcs` of the
//! receipt minus `payload` and `signature.value`.
//!
//! SCRIPT and CHAIN_SCRIPT are a synced copy of the ones in
//! `tm-crawl/crawl-record/tests/verify_js.rs` (a separate repo with no
//! dependency edge to here, so the harness cannot be shared). When
//! receipt-verify's contract changes, change both. Both speak receipt-verify
//! 3.0.0 and 4.0.0: the signer's key is pinned as a bundle with
//! `attestation_strength: 'software'` (3.0.0's ceiling), and the pinned calls
//! pass `requireInclusion: false` (4.0.0's log-inclusion default). Last synced
//! 2026-11-28 with tm-crawl#34 (c1040e1). The runners differ on purpose: this
//! one skips with a notice when node or ~/receipt-verify is missing (CI has
//! node but not the sibling checkout), crawl-record fails unless
//! TM_SKIP_JS_INTEROP=1. Set TM_REQUIRE_JS_INTEROP=1 to turn that skip into a
//! panic, so a run that must prove JS interop cannot pass silently.

use std::path::Path;
use std::process::Command;

use super::*;

const VECTOR: &str = include_str!("../../tests/vectors/crawl_record_v1.json");

const SCRIPT: &str = r#"
import { readFileSync } from 'node:fs';
const { verifyReceipt } = await import(process.env.HOME + '/receipt-verify/dist/index.js');
const receipt = JSON.parse(readFileSync(process.argv[1], 'utf8'));
// receipt-verify 2.0.0 never trusts a receipt's embedded key on its own, so the
// signer's key is pinned as the bundle, the way an offline verifier would. The
// bare call (no bundle) must refuse the record. An empty revocation feed keeps
// both calls offline. attestation_strength: 'software' matches what the record
// claims; receipt-verify 3.0.0 treats a key without it as self-asserted and
// refuses a receipt that claims more than its key.
const keys = { keys: [{ key_id: receipt.signature.key_id, algorithm: 'Ed25519',
  public_key: receipt.signature.public_key, status: 'active',
  attestation_strength: 'software' }] };
const revocations = { feed_version: 1, updated_at: receipt.timestamp, revoked_keys: [], revoked_receipts: [] };
// requireInclusion: false: receipt-verify 4.0.0 requires log inclusion by
// default; these receipts are in no TunnelMind log (a Rune receipt signed in
// the test, a tm-crawl record from tm-crawl's own store log), and this test
// checks the signature (on 3.x false is already the default).
const pinned = await verifyReceipt(receipt, { keys, revocations, noFetchKeys: true, requireInclusion: false });
const bare = await verifyReceipt(receipt, { revocations, noFetchKeys: true });
const pick = (v) => ({ valid: v.valid, errors: v.errors });
console.log(JSON.stringify({ pinned: pick(pinned), bare: pick(bare) }));
"#;

/// Hard chain check: reads `{previous, receipt}` and passes `previous` so the
/// verifier errors (not just warns) on a bad link or sequence. Same pinned-key
/// and offline setup as SCRIPT.
const CHAIN_SCRIPT: &str = r#"
import { readFileSync } from 'node:fs';
const { verifyReceipt } = await import(process.env.HOME + '/receipt-verify/dist/index.js');
const { previous, receipt } = JSON.parse(readFileSync(process.argv[1], 'utf8'));
const keys = { keys: [{ key_id: receipt.signature.key_id, algorithm: 'Ed25519',
  public_key: receipt.signature.public_key, status: 'active',
  attestation_strength: 'software' }] };
const revocations = { feed_version: 1, updated_at: receipt.timestamp, revoked_keys: [], revoked_receipts: [] };
const v = await verifyReceipt(receipt, { keys, revocations, noFetchKeys: true, previous, requireInclusion: false });
console.log(JSON.stringify({ valid: v.valid, errors: v.errors, warnings: v.warnings }));
"#;

fn vector() -> Value {
    serde_json::from_str(VECTOR).unwrap()
}

/// receipt-verify's `{pinned, bare}` results for `receipt`, each
/// `{valid, errors}`; None (see `skip`) when node or the built
/// `~/receipt-verify` checkout is missing.
fn verify_with_node(receipt: &Value) -> Option<Value> {
    run_node(SCRIPT, receipt)
}

/// Runs `script` with `input` written to a temp file (never under the repo)
/// as its one argument, and parses what it prints.
fn run_node(script: &str, input: &Value) -> Option<Value> {
    if Command::new("node").arg("--version").output().is_err() {
        return skip("node not on PATH");
    }
    let dist = std::env::var_os("HOME")
        .map(|h| Path::new(&h).join("receipt-verify/dist/index.js"))
        .filter(|p| p.exists());
    if dist.is_none() {
        return skip("~/receipt-verify/dist/index.js missing");
    }
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("input.json");
    std::fs::write(&path, input.to_string()).unwrap();
    let out = Command::new("node")
        .args(["--input-type=module", "-e", script])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "node failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(serde_json::from_slice(&out.stdout).unwrap())
}

/// The skip path of `run_node`: a notice and None, or a panic when
/// TM_REQUIRE_JS_INTEROP=1 says interop must actually run.
fn skip(why: &str) -> Option<Value> {
    if std::env::var("TM_REQUIRE_JS_INTEROP").as_deref() == Ok("1") {
        panic!("TM_REQUIRE_JS_INTEROP=1 but {why}");
    }
    eprintln!("notice: {why}; skipping receipt-verify interop test");
    None
}

/// A tamper probe must fail for its own reason, not a neighbouring one (a
/// missing pin, the strength ceiling, log inclusion): `v` is invalid with
/// exactly one error, and that error contains `want`.
fn assert_refused_for(v: &Value, want: &str) {
    assert_eq!(v["valid"], false, "{v}");
    let errors = v["errors"].as_array().unwrap();
    assert!(
        errors.len() == 1 && errors[0].as_str().unwrap().contains(want),
        "want only {want:?}: {v}"
    );
}

/// The untampered receipt verifies pinned, and the bare call refuses it
/// because its key is in no bundle.
fn assert_pinned_only(out: &Value) {
    assert_eq!(out["pinned"]["valid"], true, "{out}");
    assert_eq!(out["pinned"]["errors"], json!([]), "{out}");
    assert_eq!(
        out["bare"]["valid"], false,
        "unpinned receipt must be refused: {out}"
    );
    assert!(
        out["bare"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str().unwrap().contains("not present in key bundle")),
        "bare call must refuse the unpinned key: {out}"
    );
}

fn rune_signed(dir: &Path) -> Value {
    let s = RuneSigner::load_or_generate(&dir.join("node.key")).unwrap();
    let source = Source {
        lens: "rune".into(),
        endpoint: "/boot".into(),
        node_id: "scry-rune-001".into(),
    };
    let payload = json!({"title": "Ünïcode \u{1f600} \"quoted\"\n", "n": [1, -2], "ok": true});
    sign(payload, &s, source, Options::default()).unwrap()
}

#[test]
fn crawl_record_vector_verifies() {
    let v = vector();
    let got = verify(&v["receipt"]).unwrap();
    assert_eq!(got.key_id, "tm-crawl-fe812c12");
}

#[test]
fn signing_bytes_match_crawl_record_jcs() {
    let v = vector();
    let want = v["signing_bytes_jcs"].as_str().unwrap().as_bytes();
    assert_eq!(signing_bytes(&v["receipt"]).unwrap(), want);
}

#[test]
fn rune_signed_verifies_in_js() {
    let d = tempfile::tempdir().unwrap();
    if let Some(out) = verify_with_node(&rune_signed(d.path())) {
        assert_pinned_only(&out);
    }
}

#[test]
fn tampered_payload_fails_in_js() {
    let d = tempfile::tempdir().unwrap();
    let mut r = rune_signed(d.path());
    r["payload"]["ok"] = json!(false);
    if let Some(out) = verify_with_node(&r) {
        assert_refused_for(&out["pinned"], "payload_hash mismatch");
    }
}

#[test]
fn tampered_signed_field_fails_in_js() {
    // payload_hash is consistent here; only the signature can catch this.
    let d = tempfile::tempdir().unwrap();
    let mut r = rune_signed(d.path());
    r["source"]["node_id"] = json!("someone-else");
    if let Some(out) = verify_with_node(&r) {
        assert_refused_for(&out["pinned"], "Ed25519 signature did not verify");
    }
}

#[test]
fn chained_receipt_verifies_in_js_against_previous() {
    let d = tempfile::tempdir().unwrap();
    let s = RuneSigner::load_or_generate(&d.path().join("node.key")).unwrap();
    let source = || Source {
        lens: "rune".into(),
        endpoint: "/boot".into(),
        node_id: "scry-rune-001".into(),
    };
    let a = sign(json!({"n": 0}), &s, source(), Options::default()).unwrap();
    let opts = Options {
        previous_signature: Some(a["signature"]["value"].as_str().unwrap().into()),
        sequence: 1,
        ..Default::default()
    };
    let b = sign(json!({"n": 1}), &s, source(), opts).unwrap();
    let input = json!({"previous": a, "receipt": b});
    let Some(out) = run_node(CHAIN_SCRIPT, &input) else {
        return;
    };
    assert_eq!(out["valid"], true, "{out}");
    assert_eq!(out["errors"], json!([]), "{out}");
    // The hard check must bite: a wrong link is an error, not a warning.
    let mut bad = input.clone();
    bad["previous"]["signature"]["value"] = json!("AAAA");
    let out = run_node(CHAIN_SCRIPT, &bad).unwrap();
    assert_refused_for(&out, "chain.previous_receipt_hash mismatch");
}

#[test]
fn crawl_record_vector_verifies_in_js() {
    if let Some(out) = verify_with_node(&vector()["receipt"]) {
        assert_pinned_only(&out);
    }
}
