#!/usr/bin/env python3
"""The one required check (`gate`). CI passes the `needs` context as JSON in NEEDS_JSON.

Passes only if every needed job ended `success` or `skipped` (a job skipped by its
path filter is not a failure). `failure`, `cancelled`, an empty context or JSON that
does not parse all fail closed. Python stdlib only, so it runs on GitHub-hosted and
self-hosted runners alike.
"""
import json
import os
import sys

raw = os.environ.get("NEEDS_JSON")
if raw is None:
    raw = sys.stdin.read()
try:
    needs = json.loads(raw)
except ValueError:
    sys.exit("gate: needs context is not JSON: failing closed")
if not isinstance(needs, dict) or not needs:
    sys.exit("gate: no needs context: failing closed")
bad = []
for job, info in needs.items():
    result = info.get("result") if isinstance(info, dict) else None
    print(f"{job}\t{result}")
    if result not in ("success", "skipped"):
        bad.append(job)
if bad:
    sys.exit(f"gate: FAIL ({' '.join(bad)})")
print("gate: PASS")
