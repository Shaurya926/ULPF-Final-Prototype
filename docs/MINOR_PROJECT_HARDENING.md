# ULPF Minor Project–I: engineering hardening

This change set preserves ULPF's existing deterministic, offline preprocessing architecture,
five prototype adapters, Universal Event Schema v0.1, and six dashboard screens. It is a
prototype/single-operator hardening pass, not a claim of full SIEM or enterprise deployment readiness.

## Run locally (recommended presentation setup)

Requires Python 3.12 or newer. Use synthetic/sanitized fixtures only.

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/macOS:
# source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q
python -m uvicorn ulpf.api:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. The default local database is `data/ulpf.db`. Use a fresh
temporary DB/plugin copy when trying version changes and draft registration. Back up a previous
database and plugin folder before adopting this patch.

## Deployment boundary

- The Vercel prototype uses ephemeral `/tmp/ulpf.db`. It is **not durable storage** across
  serverless instances/cold starts. Parser registration/version edits require a writable plugin
  directory. Use the local deployment for the complete workflow; use public hosting only as an
  explicitly disposable, synthetic-data demonstration until durable storage is implemented.
- Hosted Vercel requests (except /health) fail closed if `ULPF_OPERATOR_PASSWORD` is not configured.
  Set a strong unique password in the hosting environment, not in source or documentation.
  The default username is `operator`; `ULPF_OPERATOR_USERNAME` can override it.
  Other hosted installations should set `ULPF_REQUIRE_AUTH=1` as well and terminate TLS/HTTPS.
- This is single-operator HTTP Basic protection. It is not multi-tenant RBAC, a login/session
  system, or a full security boundary for a public application. Do not expose genuine security
  logs, credentials, or customer data on the prototype.
- Docker Compose binds localhost and retains SQLite data and mutable plugin directories in named
  volumes. A pre-existing plugin volume retains its contents on future image updates; plan
  backup and migration rather than deleting volumes.
- User-authored onboarding detection is limited to literal markers. Trusted file-based adapters
  may still use regex. Registration checks saved mapping configuration and fixtures, and never
  silently turns an unreviewed draft into an active parser.
- SHA-256 compares stored raw data against the recorded hash/references. It is not blockchain,
  digital signing, or tamper-proof storage against someone who can modify all database values.

## Verification

```bash
python -m pytest -q
node --check ulpf/static/app.js
python scripts/phase2_acceptance.py
python scripts/airgap_check.py
python scripts/benchmark.py --events 500 --output /tmp/ulpf-benchmark.json
```

The acceptance/air-gap scripts write tracked report files; run them in a disposable checkout
or review those changes separately. The benchmark is a local synthetic single-process result,
not production throughput. The CI workflow is provided but remote GitHub Actions execution
is not verified until a collaborator pushes a branch and checks its run.

The new regression suite covers invalid onboarding mappings, draft registration gates,
detection rule validation, version metadata, old-event filtering, empty/invalid input,
configured operator auth, cross-site writes, streamed file size limits and raw integrity.
Browser-level responsiveness and full accessibility still require verification; the audit environment
could not launch/download Chromium. A runnable smoke script is included for the team's machine:
```bash
python -m pip install playwright
python -m playwright install chromium
python scripts/browser_smoke.py
```
It uses a disposable local DB/plugin directory and checks the critical workflow and viewport overflow;
it has not been executed successfully in the audit environment.

## Demonstration sequence

1. Load the synthetic 5-vendor sample and process non-empty lines (10 stored).
2. Open Explorer, filter DENY (5 events across 5 vendor adapters).
3. Open Inspector; verify raw, parsed, normalized, provenance and SHA-256 match.
4. Load unknown sample, ingest to quarantine, inspect evidence.
5. Analyze, preview and save a mapping draft; review and explicitly register only a valid draft.
6. Use a fresh sample, confirm plugin provenance; show version history and export NDJSON.
7. Stop and restart the local app using the same SQLite DB and plugins to confirm persistence.

## Remaining implementation items (future scope)

Durable hosted storage, authenticated multi-user access, per-tenant isolation, rate limits,
immutable external digest anchoring, full RFC/vendor format compliance, robust multi-process
concurrency/transactional filesystem deployment, search pagination and indexed fields,
streaming exports and per-source ingest connectors, live SIEM integration, event correlation
and threat analytics, dependency vulnerability audit, Docker host tests, automated browser
UI/accessibility checks, and real-world anonymized test corpus.
