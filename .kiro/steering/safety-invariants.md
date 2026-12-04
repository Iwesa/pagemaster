---
inclusion: fileMatch
fileMatchPattern: ["backend/app/services/guardrails.py", "backend/app/services/tripwire.py", "backend/app/agents/**", "backend/app/api/**"]
---
# Safety invariants

Apply these when editing the matched files. Code for several of them lives in sibling modules: `backend/app/services/gsm7.py`, `sanitizer.py` and `audit_chain.py` (re-exported by `guardrails.py`), and `backend/app/services/lifecycle.py`, `postgres_store.py` and `incident_store.py`.

## Pager payload

Every outbound pager message must:
- be ASCII and cost at most 160 GSM-7 septets. Extension characters `^ { } \ [ ~ ] |` and the euro sign count as 2. There is no UCS-2 fallback.
- start with a valid `INC-<TOKEN>` prefix and include both reply options with their short titles.
- have emails, IPv4 and IPv6 addresses and bearer tokens stripped.

Build pages only through `format_pager_payload` (`backend/app/services/sanitizer.py`). LLM text is always clamped by it.

## Determinism and SQL

- No unconstrained shell or SQL execution. Telemetry SQL is fixed and parameterized.
- MCP database tools run `SET TRANSACTION READ ONLY` and read only the views `v_recent_logs`, `v_service_topology` and `v_approved_runbooks` (`backend/app/mcp/server.py`).

## Tripwire

Authorization data (target host, approved action) is re-queried at execution time by `TripwireValidator` in `backend/app/services/tripwire.py`. Never authorize from state cached during triage (no TOCTOU).

## Option order

Option 1 is never riskier than option 2. Runbooks are listed by `risk_rank, action_id` (lower is safer: 1 pool reset or DLQ replay, 2 restart, 3 failover, 5 unrated) in both the MCP query (`backend/app/mcp/server.py`) and the in-memory seed (`_seed` in `backend/app/services/telemetry_adapters.py`). New runbooks need a `risk_rank` in `database/30_demo_seed.sql` and `SEED_RISK_RANKS`.

## SMS and webhook authorization

- Inbound replies require: the webhook shared secret, an E.164 sender equal to `ONCALL_PHONE_NUMBER`, a matching shortcode when configured, and message-`id` idempotency.
- Secret is read from `X-Webhook-Secret`, then `Authorization: Bearer`. `?secret=` is ignored unless `ALLOW_QUERY_SECRET=true`.
- Compare secrets with `hmac.compare_digest`. Fail closed: an empty or missing configured secret rejects everything (`backend/app/api/webhooks.py`, `backend/app/api/auth.py`).
- Reply tokens are never returned by public APIs or audit payloads.

## Lifecycle

- Every non-terminal state needs an exit. Approvals expire after `APPROVAL_TTL_SECONDS` (`EXPIRED`).
- Startup reconciliation moves orphaned `TRIAGING`/`EXECUTING` incidents to `FAILED`, but only those older than `INFLIGHT_STALE_SECONDS`, so it is safe with several workers.
- Every terminal state releases the fingerprint lock.
- Expiry uses the database clock (`now()` in SQL), not the application clock.
- `RESOLVED` requires all four gates (`can_resolve` in `tripwire.py`).

## Change discipline

Edits to `guardrails.py` or `tripwire.py` need matching test changes in `backend/tests/` (the `safety-guard` hook checks this). Property changes also need a Hypothesis test in `backend/tests/test_properties.py`.
