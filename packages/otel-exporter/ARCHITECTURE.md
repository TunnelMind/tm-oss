<!-- DRAFT public copy: facts and structure only; Josh rewrites public prose before publish. -->
# @tunnelmindai/otel-exporter — architecture

One Node process with no runtime dependencies. It receives OpenTelemetry traces over
OTLP/HTTP, keeps the GenAI agent and tool-call spans, signs one Receipt v1.0 per span, and
posts each as a COSE_Sign1 statement to a TunnelMind receipts log (v2). Without a log URL
and token it runs sign-only. README.md has the environment variables and the privacy
rules for span content.

## Data flow

```
agent (OTLP SDK) ─POST /v1/traces─▶ server.ts ─▶ otlp.ts / otlp-proto.ts ─▶ span.ts
                                                     (JSON or protobuf → one span shape)
span.ts (select GenAI agent/tool spans, build the payload) ─▶ receipt.ts (Receipt v1 + COSE)
                                                           ─▶ log.ts ─POST /v2/log/entries─▶ log
```

One OTLP request is exported synchronously before the response, so an error reaches the
agent's exporter. The receipt id is derived from the trace id, span id and canonical
payload, so a retried batch re-sends identical bytes.

## Modules

| file | role |
|---|---|
| `src/cli.ts` | `tm-otel-exporter`: reads the env config and starts the receiver |
| `src/server.ts` | the OTLP/HTTP receiver. Answers only to its own `Host` (loopback names, its bound address, `TM_OTEL_ALLOWED_HOSTS`) and refuses any request with an `Origin` header; binds loopback by default and has no authentication of its own |
| `src/otlp.ts`, `src/otlp-proto.ts` | OTLP JSON and protobuf parsing into one span shape; the protobuf decoder is hand-written (no protobuf runtime) |
| `src/span.ts` | GenAI semantic-convention span selection (agent and tool-call spans only) and the receipt payload; span content goes in as an HMAC-SHA256 commitment under a per-span salt and is published only when `TM_OTEL_INCLUDE_CONTENT` is set |
| `src/exporter.ts` | spans → receipts → log; `exportSpans(spans, config)` is the library entry |
| `src/receipt.ts` | Receipt v1.0 and the COSE statement, byte-compatible with `@tunnelmindai/receipt-verify` |
| `src/jcs.ts`, `src/cbor.ts` | vendored unchanged from `packages/receipt-verify`, so the signer and the verifier produce the same bytes |
| `src/log.ts` | the log write client: one statement per POST, no retry loop |
| `src/index.ts` | the package's exports |

## Tests and CI

`just test-otel-exporter` builds `packages/receipt-verify` first (`npm run
build:verifier`), then builds this package and runs `node --test test/*.test.mjs`. The
tests verify every receipt the exporter makes with the real verifier from
`../receipt-verify/dist`.

## Release state

Version 0.1.0, not published to npm. No publish workflow exists for it yet (RELEASING.md).
