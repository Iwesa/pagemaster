---
inclusion: always
---
# Tech stack and conventions

- **Language:** Python 3.13+ (`backend/Dockerfile` uses `python:3.13-slim`). Type annotations everywhere, compatible with `mypy --strict backend/app`.
- **Models:** Pydantic v2 for all state and webhook payloads. Prefer frozen models.
- **Async:** async I/O throughout. No blocking calls in request or graph paths.
- **Frameworks:** FastAPI + uvicorn (`backend/app/api/`, `backend/app/main.py`), LangGraph with Postgres checkpoints (`backend/app/agents/graph.py`), MCP SDK for telemetry (`backend/app/mcp/server.py`), asyncpg/psycopg for Postgres, Redis for the dedup lock. Pinned versions are in `backend/requirements.txt`.
- **SMS:** Africa's Talking, behind `SmsPort`. Adapters live in `backend/app/services/`.
- **Database:** Postgres 16, Redis 7, started with `docker-compose.yml`. Schema files in `database/` are applied on first volume creation only (see `database/docker-entrypoint/00_init.sh`). After editing any `database/*.sql`, run `docker compose down -v` and start again.
- **Config:** environment variables parsed in `backend/app/config.py` (`Settings.from_env`). Secrets come from the environment or `.env` (git-ignored), never from code or logs. `.env.example` lists the variables.

## Commands

```
pytest backend/tests -q            # config in pytest.ini
mypy --strict backend/app
docker compose up --build
sh scripts/smoke_compose.sh        # alert -> page -> reply -> RESOLVED
```

CI is `.github/workflows/ci.yml` (mypy, pytest with Postgres and Redis, compose smoke test).

## Testing

- Every correctness property in `.kiro/specs/pagemaster-core/design.md` needs a Hypothesis test in `backend/tests/test_properties.py` using `@settings(max_examples=200)` (existing tests also pass `deadline=None`).
- Other behaviour is covered by focused files in `backend/tests/` (for example `test_expiry.py`, `test_page_delivery.py`, `test_forgiving_replies.py`, `test_live_mode.py`, `test_sanitiser.py`). Extend them; do not replace them.
- The `.kiro/hooks/pbt-on-save.json` hook runs `test_properties.py` when files under `backend/app/agents`, `mcp` or `services` are saved.
