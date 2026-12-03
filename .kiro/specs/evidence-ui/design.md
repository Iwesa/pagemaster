# Design Document: Evidence UI

## Overview

One new read route and two demo-only mutation routes in `backend/app/api/demo.py`, one new field on `/readyz`, and a rewrite of `frontend/index.html`. Everything is dry-run only except the `/readyz` field. No new dependency, no `innerHTML`, no external URLs.

## Backend

| Item | Where | Notes |
| --- | --- | --- |
| `GET /api/demo/incidents/{id}/evidence` | `demo.py` | Returns audit events, gates, chain status, page and raw logs. |
| `POST` / `DELETE /api/demo/incidents/{id}/tamper` | `demo.py` | 404 unless `AppServices.demo_mode`. Session id from header `X-Demo-Session`. |
| `secret_required` | `ReadinessReport`, `health.py` | `True` when `alert_webhook_secret` is set, else `None` (omitted, so existing `/readyz` output is unchanged). |
| `demo_mode` | `Settings`, `AppServices` | From `DEMO_MODE`, default false. |
| `raw_logs`, `summary_source` | `AppServices` | Injected by the container. In-memory mode returns seeded sample lines and `RULE`. Real mode reads `TelemetryStore` (read-only views) and `LlmSummarizer.source_for`. |

### Gates (derived, not stored)

`tripwire_passed`: event `TRIPWIRE_PASSED` present. `step_executed`: `REMEDIATION_EXECUTED` present. `audit_committed`: `INCIDENT_RESOLVED` present. `confirmation_sent`: the outbox holds `INC-<TOKEN> RESOLVED` sent after the incident was created. State `RESOLVED` implies all four.

### Tamper

The tamper is a per-session overlay: for a session with a recorded tamper, `evidence` verifies a copy of the records in which row `seq` has an extra payload key `tampered: true` and the original hash. Stored rows are never written, so the real chain stays valid and other sessions are unaffected. The overlay map lives on `app.state`, holds at most 1000 sessions and is lost on restart.

### Page source

`LlmSummarizer` remembers, per service name (bounded to 256), whether the last summary came from the model (`AI`) or the deterministic fallback (`RULE`). The evidence route reports the most recent outcome for the incident's service.

## Frontend

- Layout: `.layout` flex row, wraps below 900 px. Panel width `min(560px, 100%)`.
- Text blocks wrap at spaces (`overflow-wrap: break-word`). Long hashes and tokens are wrapped in `.hash` / `.tok` spans (`overflow-wrap: anywhere`). Hash prefixes are 12 characters, so they do not wrap in practice.
- Confirmation hold: the first poll records existing confirmations. A later new confirmation sets `holdUntil = now + 3000` and a timer re-renders when it ends.
- Polling reuses the 2 s loop and adds one evidence request for the selected (or newest) incident while the panel is expanded.

## Correctness Properties

- **Property 1: Tamper detection.** For any valid chain of one or more records and any row index, applying the tamper to that row makes `verify_chain` report invalid with `broken_at` equal to that index, and leaves the input records unchanged. (Req 6.4, 6.5)
- **Property 2: Gate derivation.** The four gates are all true when the state is `RESOLVED`; for any other state, each gate is true only if its source event is present; adding events never turns a gate from true to false. (Req 6.3)
- **Property 3: Log redaction.** For any log line, the redacted output contains no email, no IPv4/IPv6 address and no bearer token, and redacting twice equals redacting once. (Req 6.8)

## Testing

`backend/tests/test_evidence_ui.py` covers the routes and static checks on `frontend/index.html`. Properties 1 to 3 are in `backend/tests/test_properties.py` with `@settings(max_examples=200)`. Viewport checks (390 px, 1280 px) run once in a headless browser and are recorded in the task notes.
