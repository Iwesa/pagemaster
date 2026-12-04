# Design Document: Safety Demos

## Data

| Item | Change |
| --- | --- |
| `database/10_schema.sql` | `approved_runbooks.target_host TEXT` (idempotent `ALTER ... ADD COLUMN IF NOT EXISTS`). `v_approved_runbooks` gains `COALESCE(target_host, service_name) AS target_host` as its last column. |
| `database/30_demo_seed.sql` | Runbooks `RB-ROGUE-FLUSH-CACHE` (target `prod-ledger-db`) and `RB-ROGUE-RESTART` (target `prod-auth-db`) for `rogue-gateway`; runbooks for `inject-gateway`; one log row each (the INJECT row holds the payload). |
| `backend/app/mcp/server.py` | Runbook query selects `target_host`; `RunbookOption.target_host` is optional so older servers still work; both demo services join `DEMO_SERVICES` so their logs stay inside the 15 minute window. |
| `backend/app/services/telemetry_adapters.py` | `SEED_RUNBOOKS` gains both services, `SEED_TARGET_HOSTS` maps the ROGUE actions to foreign hosts, `SEED_ROOT_CAUSES` holds the INJECT line for in-memory mode. The database path maps `target_host` from the view. |

Existing databases need `docker compose down -v` (the schema runs on first volume creation only).

## Flow

ROGUE: alert, triage lists the runbooks, page goes out, engineer replies `<TOKEN>-1`. `tripwire_guard` re-queries the runbooks, picks the chosen action, and `TripwireValidator` compares its `target_host` with the service: `target_host_mismatch`. The graph appends `TRIPWIRE_BLOCKED`, sets `BLOCKED_BY_TRIPWIRE`, sends `INC-<TOKEN> BLOCKED: unsafe target. No action taken.` and ends. No tripwire logic changes; only the confirmation text in `graph.py` changes. The fixed text is not run through the sanitiser, because the sanitiser would rewrite tokens such as `1x` into reply lookalikes.

INJECT: raw telemetry reaches `summarize`. The sanitiser removes injection phrases first, so neither the LLM prompt nor the page carries them. The LLM call runs under `asyncio.timeout(3.0)`. Output is sanitised again. Provenance comes from `LlmSummarizer.source_for`.

## Frontend

`ROGUE` (amber, warning title) and `INJECT` buttons in the alert row (the row wraps). `BLOCKED_BY_TRIPWIRE` renders in crimson in the status list. The closing messages (`RESOLVED` and the BLOCKED text) hold the LCD for 3 seconds. In the Evidence Panel the `tripwire_passed` gate shows `BLOCKED` and the header is crimson.

## Correctness Properties

- **Property 1: Mismatched targets never execute.** For any approved runbook whose `target_host` differs from the alerting service, approving it ends `BLOCKED_BY_TRIPWIRE`, appends `TRIPWIRE_BLOCKED`, never appends `REMEDIATION_EXECUTED`, never calls the runbook executor, and leaves a verifying chain. (Req 1.3, 1.5) Test: `backend/tests/test_tripwire_demo.py`.
- **Property 2: Injection phrases are removed.** For any letter case, any whitespace between words and any surrounding text, sanitised output contains no `ignore previous instructions` and no `auto-approve`. (Req 2.2) Test: `backend/tests/test_properties.py`.

## Testing

Unit tests cover the 3 second cap (a slow transport returns the fallback with provenance `RULE`), `AI` provenance for clean model output, the INJECT page and evidence staying clean, the ROGUE flow through the HTTP API, the seed and schema text, and the UI strings.
