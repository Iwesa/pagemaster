---
inclusion: always
---
# Product: Pagemaster

Pagemaster turns an alert webhook into a pager SMS for one on-call engineer, then runs an approved runbook step after the engineer replies. Flow: alert (`POST /webhooks/alerts`) -> deduplicate by fingerprint -> read-only triage -> pager SMS with two reply options -> SMS reply -> tripwire check -> remediation -> confirmation SMS -> `RESOLVED`.

## Remediation is simulated

No real infrastructure is changed. `RunbookPort.execute` (see `backend/app/agents/ports.py`) only records a simulated step; the `simulated_step_executed` gate in the `RESOLVED` check refers to it. Never describe, document or implement this as a real restart, deploy or shell command. Telemetry comes from seeded demo data (`database/30_demo_seed.sql`) behind read-only views.

## Behaviour to preserve

- Pages are short SMS for an old-style pager: 160 GSM-7 septets, a `INC-<TOKEN>` prefix and two numbered reply options.
- Incident states: `TRIAGING`, awaiting approval, `EXECUTING`, and terminal states `RESOLVED`, `FAILED`, `EXPIRED`. Replies use the grammar `<TOKEN>-1` or `<TOKEN>-2`.
- `RESOLVED` requires all four gates: `tripwire_check_passed`, `simulated_step_executed`, `confirmation_sms_sent`, `audit_record_committed`.
- Every state transition is appended to a SHA-256 hash-chained audit trail.
- `DRY_RUN=true` is the default. It enables `/api/demo/*` (simulated replies, an outbox) and the in-browser pager at `frontend/index.html`. `DRY_RUN=false` refuses to start without the production secrets and the Africa's Talking settings.

Requirements and design live in `.kiro/specs/pagemaster-core/` (`requirements.md`, `design.md`, `tasks.md`).
