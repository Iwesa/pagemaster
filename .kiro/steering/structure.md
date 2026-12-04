---
inclusion: always
---
# Structure and hexagonal boundaries

```
backend/app/
  agents/      domain: LangGraph incident state machine (graph.py) and its ports (ports.py)
  services/    adapters and pure helpers: SMS, Postgres, Redis, MCP client, guardrails, tripwire
  api/         FastAPI routes: webhooks, incidents, replies, demo, health, auth
  mcp/         read-only telemetry MCP server (server.py)
  config.py    Settings.from_env, no framework imports
  container.py wires adapters into ports (in-memory or real services)
  main.py      FastAPI app and lifespan
backend/tests/ pytest, including test_properties.py (Hypothesis)
database/      10_schema.sql, 20_roles.sql, 30_demo_seed.sql, migrations/, docker-entrypoint/00_init.sh
frontend/      index.html pager simulator
scripts/       apply_schema.sh, smoke_compose.sh
.kiro/         specs/pagemaster-core/, steering/, hooks/, settings/mcp.json
```

## Ports: `backend/app/agents/ports.py`

The domain depends only on these typed `Protocol`s, bundled in the frozen dataclass `Ports` and injected through `build_graph` in `backend/app/agents/graph.py`:

| Port | Method(s) | Adapter location |
| --- | --- | --- |
| `TelemetryPort` | `get_incident_context` | `backend/app/services/mcp_client.py`, `telemetry_adapters.py` |
| `SmsPort` | `send` | `backend/app/services/africastalking_client.py`, `retrying_sms.py` |
| `AuditPort` | `commit` | `backend/app/services/postgres_store.py`, `audit_chain.py` |
| `RunbookPort` | `list_approved`, `execute` (simulated) | `backend/app/services/telemetry_adapters.py` |
| `SummarizerPort` (optional) | `summarize` | `backend/app/services/llm_summarizer.py` |
| `PageGate` (optional) | `admit` | `backend/app/services/page_rate.py` |

## Rules

- Code in `backend/app/agents/` must not import FastAPI, Twilio, Africa's Talking, asyncpg, redis, httpx or the MCP SDK. Add a new Protocol to `ports.py` and an adapter in `backend/app/services/` instead.
- Adapters never live in `backend/app/agents/`.
- Allowed domain imports from `services/`: pure, framework-free helpers such as `backend.app.services.guardrails` (`ports.py` already imports `AuditRecord` from it).
- Wiring happens only in `backend/app/container.py`; routes in `backend/app/api/` get services from the container.
- `backend/app/config.py` stays free of FastAPI, asyncpg and redis imports.
