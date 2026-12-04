"""Runbook order: option 1 is never riskier than option 2, for every seeded service.

Runbooks are listed by ``risk_rank, action_id`` (lower is safer) in both modes: the
in-memory seed (``StaticTelemetry`` / ``SimulatedRunbooks``) and the MCP query over
``v_approved_runbooks``. The Postgres half is skipped unless ``TEST_DATABASE_URL`` is set.
"""
from __future__ import annotations

import os
import re
from collections.abc import AsyncIterator, Sequence
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

import asyncpg  # type: ignore[import-untyped]
import pytest
import pytest_asyncio

from backend.app.agents.ports import Runbook
from backend.app.mcp.server import TelemetryStore
from backend.app.services.telemetry_adapters import (
    DEFAULT_RISK_RANK,
    SEED_RISK_RANKS,
    SEED_RUNBOOKS,
    DatabaseTelemetry,
    SimulatedRunbooks,
    StaticTelemetry,
)

ROOT = Path(__file__).resolve().parents[2]
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
SEEDED_SERVICES = ("auth-db", "payment-gateway", "ledger-worker", "rogue-gateway", "inject-gateway")


def _assert_safest_first(service: str, books: Sequence[Runbook]) -> None:
    assert len(books) >= 2, service
    assert books[0].risk_rank <= books[1].risk_rank, (service, books[0], books[1])
    keys = [(b.risk_rank, b.action_id) for b in books]
    assert keys == sorted(keys), (service, keys)


def test_every_seeded_service_is_covered() -> None:
    assert set(SEED_RUNBOOKS) == set(SEEDED_SERVICES)


@pytest.mark.parametrize("service", SEEDED_SERVICES)
async def test_in_memory_option_1_is_never_riskier_than_option_2(service: str) -> None:
    _assert_safest_first(service, (await StaticTelemetry().get_incident_context(service)).runbooks)
    _assert_safest_first(service, await SimulatedRunbooks().list_approved(service))


def test_agreed_risk_ranks() -> None:
    assert SEED_RISK_RANKS["RB-AUTHDB-RESET-POOL"] == 1
    assert SEED_RISK_RANKS["RB-LEDGER-REPLAY-DLQ"] == 1
    assert SEED_RISK_RANKS["RB-PAYGW-RESTART"] == 2
    assert SEED_RISK_RANKS["RB-LEDGER-RESTART"] == 2
    assert SEED_RISK_RANKS["RB-AUTHDB-FAILOVER"] == 3
    assert DEFAULT_RISK_RANK == 5


def test_sql_seed_ranks_match_the_in_memory_fixtures() -> None:
    seed = (ROOT / "database" / "30_demo_seed.sql").read_text(encoding="utf-8")
    for books in SEED_RUNBOOKS.values():
        for action_id, _title in books:
            row = re.search(rf"\('{action_id}',[^\n]*?,\s*(\d+|DEFAULT),\s*'[^']*'\)", seed)
            assert row is not None, action_id
            sql_rank = DEFAULT_RISK_RANK if row.group(1) == "DEFAULT" else int(row.group(1))
            assert sql_rank == SEED_RISK_RANKS.get(action_id, DEFAULT_RISK_RANK), action_id


def test_schema_view_and_query_carry_risk_rank() -> None:
    schema = (ROOT / "database" / "10_schema.sql").read_text(encoding="utf-8")
    server = (ROOT / "backend" / "app" / "mcp" / "server.py").read_text(encoding="utf-8")
    assert "risk_rank    SMALLINT NOT NULL DEFAULT 5" in schema
    assert "ADD COLUMN IF NOT EXISTS risk_rank SMALLINT NOT NULL DEFAULT 5" in schema
    view = schema[schema.index("CREATE OR REPLACE VIEW v_approved_runbooks") :]
    assert "risk_rank" in view[: view.index(";")]
    assert "ORDER BY risk_rank, action_id" in server


# --- Postgres mode -------------------------------------------------------------------------------


def _with_db(url: str, name: str) -> str:
    return urlunsplit(urlsplit(url)._replace(path=f"/{name}"))


@pytest_asyncio.fixture()
async def seeded_dsn() -> AsyncIterator[str]:
    assert TEST_DATABASE_URL is not None
    name = f"pm_order_{uuid4().hex[:12]}"
    admin = await asyncpg.connect(TEST_DATABASE_URL)
    try:
        await admin.execute(f'CREATE DATABASE "{name}"')
        dsn = _with_db(TEST_DATABASE_URL, name)
        conn = await asyncpg.connect(dsn)
        try:
            for script in ("10_schema.sql", "30_demo_seed.sql"):
                await conn.execute((ROOT / "database" / script).read_text(encoding="utf-8-sig"))
        finally:
            await conn.close()
        yield dsn
    finally:
        await admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        await admin.close()


@pytest.mark.skipif(not TEST_DATABASE_URL, reason="TEST_DATABASE_URL is not set")
async def test_postgres_option_1_is_never_riskier_than_option_2(seeded_dsn: str) -> None:
    store = TelemetryStore(seeded_dsn)
    try:
        telemetry = DatabaseTelemetry(store)
        for service in SEEDED_SERVICES:
            db_books = await telemetry.list_approved(service)
            _assert_safest_first(service, db_books)
            mem_books = (await StaticTelemetry().get_incident_context(service)).runbooks
            assert [(b.action_id, b.risk_rank) for b in db_books] == [
                (b.action_id, b.risk_rank) for b in mem_books
            ], service
    finally:
        await store.close()
