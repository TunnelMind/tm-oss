# Receipts log v2 vectors (ADR-052)

Three sets, each with where it came from and how to make it again.

## `adr052-vector-py.json`: the ADR's worked examples

The two statements of ADR-052 D2 (one per content type), built by
`contracts/vector.py` in tunnelmind-spec at `9e39084`
(`specs/147-receipts-cose-leaf-adr-1/`), with their leaf hashes and the
non-minimal payload-length variant vector.py builds to show a second leaf.
The signature and key are vector.py's placeholders (zero bytes), so these
are shape and leaf vectors: the leaves must equal the ones printed in the
ADR, and the signature must fail. Captured with:

```sh
git -C tunnelmind-spec show origin/master:specs/147-receipts-cose-leaf-adr-1/contracts/vector.py > /tmp/vector.py
cd /tmp && python3 -I -c '
import io, contextlib, json, hashlib
g = {"__name__": "vector"}
with contextlib.redirect_stdout(io.StringIO()): exec(open("/tmp/vector.py").read(), g)
out = {}
for name, d in g["DIALECTS"].items():
    protected, prot_bytes, payload, sig_structure, signature, statement = g["build"](d)
    alt = (bytes([0xD2, 0x84]) + g["enc"](prot_bytes) + b"\xa0" + bytes([0x5A]) + len(payload).to_bytes(4, "big") + payload + g["enc"](signature))
    out[name] = {"cty": d["cty"], "iss": d["iss"], "sub": d["sub"], "kid": d["receipt"]["signature"]["key_id"],
      "statement_hex": statement.hex(), "leaf": "0x" + hashlib.sha256(b"\x00" + statement).hexdigest(),
      "non_minimal_payload_length_hex": alt.hex()}
print(json.dumps(out, indent=2))' > adr052-vector-py.json
```

The spec repo has no shared must-pass statement vectors yet (build outline
item 1); these are the only shared bytes so far.

## `staging/`: captured from the live staging log

Public answers of `https://data.tunnelmind.ai/v2/log` (log_id
`tunnelmind-log-v2-staging`, the weather-only staging log), captured
2026-11-29 with read-only GETs:

```sh
UA='tm-rv-dev/1.0'; B=https://data.tunnelmind.ai/v2/log
curl -fsS -A "$UA" "$B/sth?tree_size=1301" > sth-1301.json
curl -fsS -A "$UA" "$B/sth?tree_size=10" > sth-10.json
curl -fsS -A "$UA" "$B/proof/consistency?first=10&second=1301" > consistency-10-1301.json
curl -fsS -A "$UA" "$B/proof/inclusion?leaf_index=5&tree_size=10" > inclusion-5-10.json
curl -fsS -A "$UA" "$B/entries/1a4c1297b388a5238953ab03c8f5436a0567a20c9f53632a4a3e6d6c6ba954a4" > entry-1300.json
curl -fsS -A "$UA" "$B/entries/865f0ae00396f2c26738a191222f586d717ca791ad8fe9ad0907bea1fd71aafb" > entry-1299.json
for f in *.json; do python3 -m json.tool $f > /tmp/x && mv /tmp/x $f; done
```

The entry answers carry the statement **with its payload detached**, as the
log serves it to the public: weather payloads are owner-only, so no payload
is in this public repository. These vectors therefore check heads, proofs,
consistency and the detached statement's header, not the COSE signature.
The full path (signature, inner receipt, inclusion) was run by hand against
1,301 statements of this log held on the issuer's machine (all passed);
that run is not reproducible from this repository.

## `test-profile/`: the G5 check 3 shape, generated

A test v1 log, a test v2 log, a post-freeze Receipt v1.0 and its
statement, and the **recorded** answers of the two routes a verifier calls:
the v1 proof route's "not yet sequenced" 404 and the Q12 lookup
`GET /v2/log/entries?iss&receipt_id&payload_sha256` (D9), which is not
deployed yet, so its answer is written to D9's description and data-api's
`GET /v2/log/entries/{id}` shape, plus D9's `earliest_sth` and consistency
proof. Test keys only, derived from public labels. Made with:

```sh
npm run build && node scripts/gen-v2-vectors.mjs
```

`test/v2-lookup.test.mjs` regenerates them and fails if a byte changed.
When the lookup route ships, replace `lookup-200.json` with a capture from
the test v2 log and keep the test.
