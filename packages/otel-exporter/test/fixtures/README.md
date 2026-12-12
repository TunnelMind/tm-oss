# Fixture provenance

`thermograph-otlp.json` is a **modelled, sanitized** OTLP trace of a
Thermograph (tm-weather) forecast run, not a recording. As of 2026-12-12
`tm-weather` has no OpenTelemetry instrumentation and no exported traces, so
there was nothing to record. The shape follows the GenAI semantic conventions
the exporter accepts:

- one `invoke_agent Thermograph` span;
- two `execute_tool` children: `fetch_nbm_forecast` and `score_brier`;
- one ordinary HTTP child span (ignored by the exporter).

Sanitization: the station (`KMDW`), model name, timestamps, token counts and
tool payloads are public-looking or invented. There are no API keys, tokens,
wallet addresses, positions, order ids, P&L, private hostnames or URLs, and no
Polymarket-derived data. Replace this file with a recorded, sanitized trace
when Thermograph emits OTLP; keep the same properties and the same span
shapes so the tests keep testing the exporter, not private data.