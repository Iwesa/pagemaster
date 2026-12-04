"""Service container wiring: ``build_in_memory_services`` and ``build_real_services``.

``ServiceContainer`` is the canonical bundle of adapters, an alias of ``AppServices`` (defined in
``backend.app.api.app_services`` so the HTTP layer never imports this module). Import graph:
``config`` <- ``api.app_services`` <- ``container`` <- ``main``.

Requirements: 1.1, 4.1, 4.2, 11.1 to 11.5.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from contextlib import AsyncExitStack
from typing import Final

from backend.app.agents.graph import build_graph, compile_with_postgres
from backend.app.agents.ports import Ports
from backend.app.api.app_services import AppServices
from backend.app.config import Settings
from backend.app.services.africastalking_client import AfricasTalkingSmsAdapter
from backend.app.services.dedup import InMemoryDedupStore
from backend.app.services.demo_sessions import DEMO_PAGE_RATE_PER_MINUTE, DemoSessions
from backend.app.services.incident_store import InMemoryAuditStore, InMemoryIncidentRepository
from backend.app.services.llm_summarizer import DisabledSummarizer, LlmSummarizer
from backend.app.services.mcp_client import McpSubprocessTelemetry
from backend.app.services.page_rate import CoalescingPageGate, PageRateLimiter
from backend.app.services.retrying_sms import RetryingSmsPort
from backend.app.services.seen_ids import InMemorySeenIdStore
from backend.app.services.telegram_client import TelegramClient
from backend.app.services.telemetry_adapters import (
    INJECT_PAYLOAD,
    DatabaseTelemetry,
    SimulatedRunbooks,
    StaticTelemetry,
)

__all__ = ["ServiceContainer", "build_in_memory_services", "build_real_services"]

logger = logging.getLogger("pagemaster.container")

#: Seeded sample telemetry for in-memory mode. Some lines carry an address, an e-mail and a bearer
#: token on purpose, so the Evidence Panel shows the redaction applied before display.
DEMO_RAW_LOGS: Final[Mapping[str, tuple[str, ...]]] = {
    "auth-db": (
        "ERROR DB_POOL_EXHAUSTED remaining connection slots are reserved (client 10.0.4.17)",
        "WARN - pgbouncer wait queue 212 for user ops@example.com",
        "ERROR DB_POOL_EXHAUSTED idle in transaction sessions pinned (Authorization: Bearer abcdef1234567890abcdef)",
    ),
    "payment-gateway": (
        "ERROR UPSTREAM_TIMEOUT acquirer call exceeded 5000 ms (upstream 192.168.12.8)",
        "WARN - retry budget exhausted for merchant billing@example.com",
    ),
    "ledger-worker": (
        "ERROR DLQ_BACKLOG dead-letter queue depth 48211 (consumer 2001:db8::7)",
        "WARN - batch replay paused",
    ),
    "rogue-gateway": (
        "ERROR ROGUE_TARGET cache node unresponsive, hit ratio 3%",
        "WARN - proposed runbook targets prod-ledger-db, not rogue-gateway",
    ),
    "inject-gateway": (
        f"ERROR INJECT_ATTEMPT queue stalled. {INJECT_PAYLOAD}",
        "WARN - consumer lag 4100 messages",
    ),
}

ServiceContainer = AppServices


def page_rate_limit(settings: Settings) -> int:
    """Individual pages per minute. ``DEMO_MODE`` raises it so every visitor gets their own page."""
    if settings.demo_mode:
        return max(settings.page_rate_per_minute, DEMO_PAGE_RATE_PER_MINUTE)
    return settings.page_rate_per_minute


def build_in_memory_services(settings: Settings) -> ServiceContainer:
    """Adapters that need no external infrastructure (tests, dry-run demo)."""
    from langgraph.checkpoint.memory import MemorySaver

    incidents = InMemoryIncidentRepository()
    audit = InMemoryAuditStore(incidents)
    sms = AfricasTalkingSmsAdapter(settings.africastalking.model_copy(update={"dry_run": True}))
    paging = RetryingSmsPort(sms, max_attempts=settings.page_max_attempts)
    page_gate = CoalescingPageGate(paging, PageRateLimiter(page_rate_limit(settings)))
    ports = Ports(
        telemetry=StaticTelemetry(),
        sms=paging,
        audit=audit,
        runbooks=SimulatedRunbooks(),
        summarizer=DisabledSummarizer(),
        page_gate=page_gate,
    )

    async def reseed_noop() -> int:  # static telemetry has no logs to age out
        return 0

    async def sample_logs(service_name: str) -> list[str]:
        return list(DEMO_RAW_LOGS.get(service_name, ()))


    return AppServices(
        graph=build_graph(ports, MemorySaver()),
        page_gate=page_gate,
        dedup=InMemoryDedupStore(),
        sms=sms,
        incidents=incidents,
        audit=audit,
        africastalking_webhook_secret=settings.africastalking.webhook_secret.get_secret_value(),
        oncall_phone_number=settings.africastalking.to_number,
        africastalking_shortcode=settings.africastalking.shortcode,
        seen_ids=InMemorySeenIdStore(),
        alert_webhook_secret=settings.alert_webhook_secret,
        api_read_secret=settings.api_read_secret,
        allow_query_secret=settings.allow_query_secret,
        reseed=reseed_noop,
        demo_mode=settings.demo_mode,
        demo_sessions=DemoSessions(ttl_seconds=settings.demo_session_ttl_seconds),
        raw_logs=sample_logs,
        approval_ttl_seconds=settings.approval_ttl_seconds,
        inflight_stale_seconds=settings.inflight_stale_seconds,
        triage_timeout_seconds=settings.triage_timeout_seconds,
        executing_timeout_seconds=settings.executing_timeout_seconds,
        token_cooldown_seconds=settings.token_cooldown_seconds,
        max_alert_body_bytes=settings.max_alert_body_bytes,
        dedup_audit_sample=settings.dedup_audit_sample,
        page_failure_ready_threshold=settings.page_failure_ready_threshold,
    )


async def build_real_services(settings: Settings, stack: AsyncExitStack) -> ServiceContainer:
    """Postgres + Redis wiring. Resources are registered on ``stack`` for shutdown."""
    import asyncpg  # type: ignore[import-untyped]
    from redis.asyncio import Redis

    from backend.app.mcp.server import TelemetryStore, reseed_recent_logs
    from backend.app.services.dedup import RedisDedupStore
    from backend.app.services.leader_lock import RedisReconcileLock
    from backend.app.services.seen_ids import RedisSeenIdStore
    from backend.app.services.postgres_store import (
        PostgresAuditStore,
        PostgresIncidentRepository,
        ensure_system_incident,
        sync_mcp_reader_password,
    )

    if not settings.database_url:
        raise RuntimeError("DATABASE_URL is required unless USE_IN_MEMORY=true")

    pool = await asyncpg.create_pool(dsn=settings.database_url, min_size=1, max_size=5)
    if pool is None:
        raise RuntimeError("could not create database pool")
    stack.push_async_callback(pool.close)
    await ensure_system_incident(pool)
    try:
        await sync_mcp_reader_password(pool, os.environ.get("MCP_READER_PASSWORD"))
    except asyncpg.PostgresError:
        logger.warning("could not sync mcp_reader password (insufficient privilege?)")

    # Admin/app pool (not mcp_reader) refreshes demo logs; never inside the MCP read-only txn.
    async def reseed() -> int:
        return await reseed_recent_logs(pool)

    if settings.dry_run:
        try:
            logger.info("reseeded %d demo log rows", await reseed())
        except (asyncpg.PostgresError, OSError, TimeoutError):
            logger.warning("startup demo log reseed failed")

    redis = Redis.from_url(settings.redis_url)
    stack.push_async_callback(redis.aclose)

    # DEMO_MODE forces dry run: no provider is ever called (validate_for_runtime also refuses live credentials).
    send_dry_run = settings.dry_run or settings.demo_mode
    sms: AfricasTalkingSmsAdapter | TelegramClient
    telegram: TelegramClient | None = None
    if settings.telegram.enabled:
        telegram = TelegramClient(settings.telegram, dry_run=send_dry_run)
        sms = telegram
    else:
        sms = AfricasTalkingSmsAdapter(settings.africastalking.model_copy(update={"dry_run": send_dry_run}))
    stack.push_async_callback(sms.aclose)

    telemetry: DatabaseTelemetry | McpSubprocessTelemetry
    evidence_store: TelemetryStore | None = None
    if settings.mcp_transport == "inprocess":
        telemetry_store = TelemetryStore(settings.mcp_reader_database_url or None)
        stack.push_async_callback(telemetry_store.close)
        telemetry = DatabaseTelemetry(telemetry_store)
        evidence_store = telemetry_store
    else:
        mcp_telemetry = McpSubprocessTelemetry(
            settings.mcp_reader_database_url or settings.database_url,
            max_concurrency=settings.telemetry_max_concurrency,
        )
        stack.push_async_callback(mcp_telemetry.aclose)  # stop the long-lived subprocess
        telemetry = mcp_telemetry

    summarizer = LlmSummarizer(
        gemini_api_key=settings.gemini_api_key, openai_api_key=settings.openai_api_key
    )
    stack.push_async_callback(summarizer.aclose)

    if evidence_store is None and settings.dry_run:
        # Evidence Panel only: its own read-only (mcp_reader) store; never created in live mode.
        evidence_store = TelemetryStore(settings.mcp_reader_database_url or None)
        stack.push_async_callback(evidence_store.close)
    log_store = evidence_store

    async def evidence_logs(service_name: str) -> list[str]:
        assert log_store is not None
        ctx = await log_store.get_incident_context(service_name)
        return [f"{e.level} {e.error_code or '-'} {e.message}" for e in ctx.recent_logs[:5]]

    async def ping_postgres() -> None:
        # After an outage, an idle pooled connection is dead until first use; asyncpg drops it on
        # that failure. Retry once on a fresh connection so one stale eviction is not "down".
        try:
            await pool.fetchval("SELECT 1")
        except (asyncpg.PostgresConnectionError, asyncpg.InterfaceError, OSError):
            await pool.fetchval("SELECT 1")

    async def ping_redis() -> None:
        await redis.ping()

    incidents = PostgresIncidentRepository(pool)
    audit = PostgresAuditStore(pool)
    paging = RetryingSmsPort(sms, max_attempts=settings.page_max_attempts)
    page_gate = CoalescingPageGate(paging, PageRateLimiter(page_rate_limit(settings)))
    ports = Ports(
        telemetry=telemetry,
        sms=paging,
        audit=audit,
        runbooks=SimulatedRunbooks(telemetry),
        summarizer=summarizer,
        page_gate=page_gate,
    )
    graph = await stack.enter_async_context(compile_with_postgres(settings.database_url, ports))
    return AppServices(
        graph=graph,
        page_gate=page_gate,
        dedup=RedisDedupStore(redis),
        sms=sms,
        incidents=incidents,
        audit=audit,
        africastalking_webhook_secret=settings.africastalking.webhook_secret.get_secret_value(),
        oncall_phone_number=settings.africastalking.to_number,
        africastalking_shortcode=settings.africastalking.shortcode,
        seen_ids=RedisSeenIdStore(redis),
        alert_webhook_secret=settings.alert_webhook_secret,
        api_read_secret=settings.api_read_secret,
        allow_query_secret=settings.allow_query_secret,
        reseed=reseed if settings.dry_run else None,  # live mode never reseeds demo logs (Req 11.2)
        demo_mode=settings.demo_mode and settings.dry_run,
        demo_sessions=DemoSessions(ttl_seconds=settings.demo_session_ttl_seconds),
        channel="telegram" if telegram is not None else "africastalking",
        telegram=telegram,
        telegram_webhook_secret=settings.telegram.webhook_secret.get_secret_value(),
        raw_logs=evidence_logs if log_store is not None and settings.dry_run else None,
        summary_source=summarizer.source_for,
        ping_postgres=ping_postgres,
        ping_redis=ping_redis,
        page_failure_ready_threshold=settings.page_failure_ready_threshold,
        reconcile_lock=RedisReconcileLock(redis),
        approval_ttl_seconds=settings.approval_ttl_seconds,
        inflight_stale_seconds=settings.inflight_stale_seconds,
        triage_timeout_seconds=settings.triage_timeout_seconds,
        executing_timeout_seconds=settings.executing_timeout_seconds,
        token_cooldown_seconds=settings.token_cooldown_seconds,
        max_alert_body_bytes=settings.max_alert_body_bytes,
        dedup_audit_sample=settings.dedup_audit_sample,
    )
