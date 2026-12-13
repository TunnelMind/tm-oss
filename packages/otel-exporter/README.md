<!-- DRAFT public copy: facts and structure only; Josh rewrites public prose before publish. -->
# @tunnelmindai/otel-exporter

Minimal OpenTelemetry exporter for GenAI agents: **agent and tool-call spans in,
signed COSE receipts in TunnelMind's receipts log out**. One OTLP endpoint; no
OpenTelemetry SDK dependency, no runtime dependencies.

An agent already emitting OTLP traces points one env var at this process:

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
```

The exporter accepts OTLP/HTTP `application/json` and `application/x-protobuf`
at `POST /v1/traces`, keeps the GenAI agent/tool spans, signs one Receipt v1.0
per span, wraps each in the log's COSE_Sign1 statement and posts it to
`POST /v2/log/entries`. The receipt id is deterministic per span (trace id,
span id and canonical payload), so a retried OTLP batch re-sends the same
bytes and the log answers the resend from its store instead of appending a
second leaf.

## Run

```sh
npm install -g @tunnelmindai/otel-exporter   # not published yet; see Development

export TM_OTEL_ISSUER='https://tunnelmind.ai/agents/my-agent'
export TM_OTEL_KEY_ID='my-agent-2026-12'
export TM_OTEL_SIGNING_KEY_FILE="$HOME/.config/tm-otel/key.pkcs8.b64"  # base64 PKCS#8 Ed25519
export TM_OTEL_LOG_URL='https://…'           # the log you were issued a token for; no default
export TM_OTEL_LOG_TOKEN='…'                 # omit both for sign-only mode

tm-otel-exporter
# [otel-exporter] listening on http://127.0.0.1:4318/v1/traces
# [otel-exporter] agent env: OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
```

The agent needs only `OTEL_EXPORTER_OTLP_ENDPOINT`. The operator configures the
exporter once. It binds loopback by default; exposing it beyond loopback needs
authentication in front of it (the exporter has none).

The receiver answers only to its own `Host` (a loopback name, the address it is
bound to, or a name listed in `TM_OTEL_ALLOWED_HOSTS`) on its own port, and
refuses (403) any request carrying an `Origin` header. OTLP SDKs send no
`Origin`; a browser sends one on every POST. This stops a web page that
rebinds its own DNS name to 127.0.0.1 from using the receiver as a signing
oracle for spans it invents.

| env | default | meaning |
|---|---|---|
| `TM_OTEL_ISSUER` | required | Issuer URI the log's key registration binds to this key |
| `TM_OTEL_KEY_ID` | required | Key id in the log's key document |
| `TM_OTEL_SIGNING_KEY` / `TM_OTEL_SIGNING_KEY_FILE` | required | Base64 PKCS#8 Ed25519 private key, or a file holding it |
| `TM_OTEL_LOG_URL` | none | Log base; `/v2/log/entries` is appended. Required with the token; unset (with the token unset) means sign-only |
| `TM_OTEL_LOG_TOKEN` | unset | Log bearer token. Required with the URL; setting one without the other exits 1 |
| `TM_OTEL_CONTENT_SECRET_FILE` | derived from the signing key | Canonical base64 secret (at least 32 bytes) for the per-span content salt. Recommended if you rotate signing keys or may reveal spans later (see "Why keyed") |
| `TM_OTEL_ALLOWED_HOSTS` | none | Comma-separated extra `Host` names (no port) the receiver answers to |
| `TM_OTEL_LISTEN` | `127.0.0.1:4318` | `[host:]port` for the OTLP receiver |
| `TM_OTEL_LENS` | `otel` | Receipt `source.lens` |
| `TM_OTEL_NODE_ID` | span's `service.name` | Receipt `source.node_id` |
| `TM_OTEL_ENDPOINT` | `otlp/v1/traces` | Receipt `source.endpoint` |
| `TM_OTEL_INCLUDE_CONTENT` | `0` | `1`/`true` publishes raw span content (see below) |
| `TM_OTEL_MAX_BODY_BYTES` | `4194304` | OTLP request body cap |

Library use: `exportSpans(spans, config)` takes normalized spans from
`parseOtlpJson` / `parseOtlpProtobuf`; `createOtlpServer({ config })` returns a
`node:http` server.

## What is in a receipt

One receipt per GenAI span, `payload.format = "otel-genai-span/1"`:

- span identity: `trace_id`, `span_id`, `parent_span_id`, `name`, `kind`,
  start/end time (unsigned 64-bit nanoseconds; anything else refuses the
  request), status code;
- `operation`: `invoke_agent`, `create_agent` or `execute_tool`. Other spans
  (chat, embeddings, HTTP, database) are counted and ignored;
- curated metadata only: agent id/name, tool name/call id/type, provider,
  request/response model, input/output token counts, `service.name` and
  `service.version`;
- `content_hmac_sha256`: HMAC-SHA256 under a per-span salt over the RFC 8785
  (JCS) encoding of `{attributes, events, links, resource, scope, status}`,
  i.e. every span attribute, including prompt/response text and tool
  arguments/results.

By default **no raw content is published**: not prompts, responses, tool
arguments/results, events, or resource attributes beyond service name/version.
Set `TM_OTEL_INCLUDE_CONTENT=1` to add the exact `content` object that was
committed to, plus its `content_salt`. That publishes everything the span
carried, so use it only where the spans are already public.

**Published as sent, not hashed:** the span `name`, the agent id and name, the
tool name, call id and type, the provider, the request/response model,
token counts, `service.name` and `service.version`. Do not put secrets in
those.

**Why keyed.** A plain SHA-256 of short or guessable content (a tool call with
a known argument set) could be confirmed by anyone hashing candidates, forever,
in an append-only log. The salt is
`HMAC-SHA256(secret, "tm-otel-exporter/content-salt/v1/<mode>" 0 trace_id 0 span_id)`,
where `<mode>` is `hashed` (content withheld) or `revealed`
(`TM_OTEL_INCLUDE_CONTENT=1`),
and only the operator holds `secret` (by default
`HKDF-SHA256(signing seed, info "tm-otel-exporter/content-secret/v1")`, or the
file in `TM_OTEL_CONTENT_SECRET_FILE`). The salt is deterministic per span, so
a retried span re-sends identical bytes. To reveal one span later, publish its
`content` and `content_salt`; anyone recomputes
`HMAC-SHA256(salt, JCS(content))`. Revealing one salt reveals neither the
secret nor any other span's salt. The mode is part of the salt so that
switching a receiver to `TM_OTEL_INCLUDE_CONTENT=1` does not make it a salt
oracle: a span replayed with an earlier span's (public) trace and span ids
gets that span's `revealed` salt, which does not open its `hashed`
commitment. To reveal a hashed span on purpose, compute
`spanSalt(secret, span, 'hashed')` yourself. Changing the secret (or the
signing key, for the derived default) changes commitments for new spans only.

**Key rotation and old commitments.** With the derived default, the secret
is tied to the signing key: after you rotate the signing key, opening (or
re-deriving the salt of) a span signed before the rotation needs the
**retired signing seed**, which a rotation should normally leave behind. If
you rotate signing keys, or may want to reveal spans later, set
`TM_OTEL_CONTENT_SECRET_FILE` to a secret of its own (for example
`openssl rand -base64 32`) and keep it as long as you may need to open old
spans. The startup line says which source is in use.

**Time.** The receipt `timestamp` is the span's own claimed end time (its start
time when the end is unset; a span with neither is ignored). It is the agent's
claim, never the exporter's clock, so retries stay byte-identical. The only
witnessed time is the log's inclusion time.

## Viewing and verifying

Each exported receipt returns two links:

- `url`: the log entry (`<log>/v2/log/entries/<entry_id>`), public JSON once
  the log has stored the statement. A `Location` header from the log is used
  only when it is on the configured log's origin under `/v2/log/entries/`;
  otherwise the computed URL is reported;
- `verifyUrl`: <https://tunnelmind.ai/standards/receipt-format/v1>, the public
  verifier (`@tunnelmindai/receipt-verify`) and its offline procedure.

**No hosted receipt-viewer route exists.** The log entry URL is JSON, not a
page, and the verifier is a library/CLI, not a website. A viewer page (paste a
receipt or entry id, see the checks) is the missing piece; this package does
not fake one. The server prints both links for every receipt, and
`exportSpans()` returns them.

## Log admission status (v0)

The receipt and COSE formats are the log's existing ones (ADR-052): the
statement is verified in tests by the monorepo's real verifier under a test
profile, including a signed tree head and inclusion proof.

**Live posting needs a server-side change that is not part of this package.**
As of 2026-12-12 the staging write route admits only weather statements plus
the agent-registration and outside-caller content types; a generic Receipt
v1.0 content type (`application/vnd.tunnelmind.receipt+json`) is refused with
`cty_mismatch`. Before an operator can post, the log needs:

1. an OTel issuer key in its key document (`use: "receipt"`, `iss`, `cty`);
2. admission of the GenAI span receipt content type and its subject/stream
   rule;
3. an issuer token.

Those are log/registration changes (Josh's, with review), not exporter
changes. **Tests never call the log**: every log test runs against a loopback
stub, and CI makes no outside calls. There are no production writes.

## Development

```sh
cd packages/otel-exporter
npm ci
npm run build:verifier   # builds the sibling verifier used by the tests
npm test                 # 36 tests: JSON/protobuf, receipts, log, server
```

The tests use a sanitized Thermograph (tm-weather) trace fixture,
`test/fixtures/thermograph-otlp.json`: one agent span, two tool spans and an
HTTP span, with public-looking station/model values and no credentials,
positions, keys, or private data. **tm-weather has no OTel instrumentation
yet, so this is a modelled fixture, not a recording**; it exists so the
exporter is tested against Thermograph's shape first, and can be replaced by
a recorded one when the agent emits OTLP. The protobuf test uses a small
test-only encoder; a hand-assembled byte sequence anchors the OTLP field
numbers (including `Status.message = 2`, `Status.code = 3`).

JCS and deterministic CBOR are vendored unchanged from
`packages/receipt-verify` (Apache-2.0) because the npm release of
`@tunnelmindai/receipt-verify` is 3.0.0 and the v2 statement primitives are in
the unpublished 4.0.0. The tests verify every statement with that sibling
package, so the vendored bytes cannot silently drift from the verifier. Once
4.0.0 is published, the two files can become a dependency again.

## v0 limits

- agent + tool-call spans only; no chat, embeddings, metrics, logs, links as
  separate receipts, or trace-level batching;
- one receipt per span, no queue, no retry loop, no persistence. A failed log
  post fails the OTLP request (the SDK may retry); deterministic ids keep the
  retry byte-identical. The receipt timestamp is the span's end time (else
  start time) for the same reason, so a span replayed from before the key's
  validity window will not verify;
- no hosted TunnelMind endpoint and no production log write path yet; the
  operator runs the exporter;
- no key generation or registration: keys come from the operator, registered
  with the log out of band.