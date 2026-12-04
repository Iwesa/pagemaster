"""DRY_RUN-only demo routes: simulated SMS replies, dry-run outbox, reseed, Evidence Panel and sessions.

The router is included only when ``DRY_RUN=true``; each handler also 404s unless the SMS
adapter is in dry-run mode, so live mode never exposes demo features.

``DEMO_MODE=true`` adds per-visitor isolation. The first alert a browser fires hands out an HTTP-only
cookie (``pm_demo``, path ``/api/demo``); reads never create sessions. The registry in ``services/demo_sessions.py`` maps it to the
incidents that browser created. Lists, the outbox, replies and evidence only see the caller's own
incidents, ``POST /api/demo/reset`` clears them, and a periodic sweep (``run_demo_sweep``) clears
sessions that were idle for the TTL (30 minutes by default).
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Collection, Sequence
from datetime import datetime
from typing import Annotated, Final, Literal
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator

from backend.app.api.app_services import AppServices, Services
from backend.app.api.incidents import IncidentView, _redact
from backend.app.api.replies import handle_reply
from backend.app.api.webhooks import AlertAccepted, AlertDeduplicated, AlertPayload, accept_alert
from backend.app.api.workflow import fail_incident
from backend.app.services.africastalking_client import AfricasTalkingSmsAdapter
from backend.app.services.demo_sessions import DemoCapacityError, session_scope
from backend.app.services.guardrails import (
    PAGER_MAX_CHARS,
    AuditRecord,
    gsm7_septets,
    sanitize_pager_text,
    verify_chain,
)
from backend.app.services.incident_store import ACTIVE_STATUSES, SYSTEM_INCIDENT_ID, IncidentRecord, IncidentStatus
from backend.app.services.sms_common import OutboxMessage

__all__ = [
    "DEMO_AWAITING_TTL_SECONDS",
    "SESSION_COOKIE",
    "DemoOutboxMessage",
    "DemoReply",
    "DemoReseedResult",
    "EvidenceView",
    "ResetResult",
    "TamperResult",
    "apply_tamper",
    "demo_alert",
    "demo_evidence",
    "demo_incidents",
    "demo_outbox",
    "demo_reply",
    "demo_reseed",
    "demo_reset",
    "demo_restore",
    "demo_router",
    "demo_tamper",
    "derive_gates",
    "expire_stale_demo_awaiting",
    "redact_log_line",
    "run_demo_sweep",
    "sweep_demo_sessions",
]

logger = logging.getLogger("pagemaster.api")

demo_router = APIRouter(prefix="/api/demo")

SESSION_COOKIE: Final[str] = "pm_demo"
SESSION_COOKIE_PATH: Final[str] = "/api/demo"
FULL_RETRY_AFTER_SECONDS: Final[int] = 60
#: Demo mode only: an unanswered page (``AWAITING_APPROVAL``) expires after 5 minutes, not the approval TTL.
DEMO_AWAITING_TTL_SECONDS: Final[float] = 300.0
_LIVE_STATES: Final[tuple[IncidentStatus, ...]] = ("TRIAGING", "AWAITING_APPROVAL", "EXECUTING")


# --- Sessions ------------------------------------------------------------------------------------


def _https(request: Request) -> bool:
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "") == "https"


def _existing_session(request: Request, services: AppServices) -> str | None:
    sid = request.cookies.get(SESSION_COOKIE)
    return sid if sid is not None and services.demo_sessions.get(sid) is not None else None


async def demo_session(request: Request, services: Services) -> str | None:
    """The caller's live session id under ``DEMO_MODE``, else ``None``. Never creates a session.

    Reads without a cookie therefore cost nothing and cannot fill the registry.
    """
    return _existing_session(request, services) if services.demo_mode else None


async def demo_session_new(request: Request, response: Response, services: Services) -> str | None:
    """Like ``demo_session`` but creates the session and its cookie when there is none yet.

    Only the route that starts incidents uses it.
    """
    if not services.demo_mode:
        return None
    existing = _existing_session(request, services)
    if existing is not None:
        return existing
    registry = services.demo_sessions
    try:
        created = registry.create()
    except DemoCapacityError:
        raise HTTPException(
            status_code=503,
            detail="demo is full, try again soon",
            headers={"Retry-After": str(FULL_RETRY_AFTER_SECONDS)},
        ) from None
    response.set_cookie(
        SESSION_COOKIE,
        created,
        httponly=True,
        samesite="lax",
        secure=_https(request),
        path=SESSION_COOKIE_PATH,
    )
    return created


Session = Annotated[str | None, Depends(demo_session)]
NewSession = Annotated[str | None, Depends(demo_session_new)]


def _visible(services: AppServices, sid: str | None, incident_id: UUID) -> bool:
    """Whether the caller may see ``incident_id``. Without ``DEMO_MODE`` everything is visible."""
    return not services.demo_mode or (sid is not None and services.demo_sessions.owns(sid, incident_id))


def _require_visible(services: AppServices, sid: str | None, incident_id: UUID) -> None:
    if not _visible(services, sid, incident_id):
        raise HTTPException(status_code=404, detail="incident not found")


async def _end_incidents(services: AppServices, incident_ids: Sequence[UUID], reason: str) -> int:
    """Fail the still-active incidents among ``incident_ids`` (this frees their dedup fingerprint)."""
    ended = 0
    for incident_id in incident_ids:
        try:
            incident = await services.incidents.get(incident_id)
            if incident is not None and incident.state in ACTIVE_STATUSES:
                await fail_incident(services, incident, reason, None)
                ended += 1
        except Exception:
            logger.exception("could not end demo incident %s", incident_id)
    return ended


async def sweep_demo_sessions(services: AppServices) -> int:
    """Drop every session idle for the TTL and fail its active incidents. Returns sessions removed."""
    registry = services.demo_sessions
    removed = 0
    for sid in registry.expired():
        session = registry.pop(sid)
        if session is None:
            continue
        await _end_incidents(services, list(session.incidents), "demo_session_expired")
        removed += 1
    if removed:
        logger.info("demo sweep removed %d idle sessions", removed)
    return removed


async def expire_stale_demo_awaiting(services: AppServices) -> int:
    """Expire ``AWAITING_APPROVAL`` incidents older than 5 minutes (or the approval TTL when shorter).

    A demo visitor who walks away would otherwise hold an incident, a token and a slot under the live
    cap for the full approval TTL. Uses the store clock, exactly like the reaper. Returns the count.
    """
    ttl = min(float(services.approval_ttl_seconds), DEMO_AWAITING_TTL_SECONDS)
    expired = await services.lifecycle.reap_once(ttl)
    if expired:
        logger.info("demo sweep expired %d unanswered pages", expired)
    return expired


async def run_demo_sweep(services: AppServices, interval_seconds: float) -> None:
    """Background loop for ``DEMO_MODE``: every ``interval_seconds`` sweep idle sessions and stale pages."""
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await sweep_demo_sessions(services)
        except Exception:
            logger.exception("demo sweep failed")
        try:
            await expire_stale_demo_awaiting(services)
        except Exception:
            logger.exception("demo expiry of unanswered pages failed")


# --- Models --------------------------------------------------------------------------------------


class DemoReply(BaseModel):
    """Reply by ``incident_id`` (preferred) or, for backward compatibility, ``token``."""

    model_config = ConfigDict(extra="forbid")

    incident_id: UUID | None = None
    token: str | None = Field(default=None, pattern=r"^[A-Za-z0-9]{2}$")
    choice: Literal[1, 2]

    @model_validator(mode="after")
    def _exactly_one_target(self) -> DemoReply:
        if (self.incident_id is None) == (self.token is None):
            raise ValueError("provide exactly one of incident_id or token")
        return self


class DemoOutboxMessage(BaseModel):
    text: str
    sent_at: str
    #: Incident this pager message belongs to, when it can be determined.
    incident_id: UUID | None = None


def _dry_run_adapter(services: AppServices) -> AfricasTalkingSmsAdapter:
    """Return the dry-run SMS adapter, or 404 so live mode never exposes demo features."""
    sms = services.sms
    if not isinstance(sms, AfricasTalkingSmsAdapter) or not sms.dry_run:
        raise HTTPException(status_code=404, detail="not found")
    return sms


def _require_demo_mode(services: AppServices) -> None:
    _dry_run_adapter(services)
    if not services.demo_mode:
        raise HTTPException(status_code=404, detail="not found")


# --- Alerts, incidents, replies, outbox ----------------------------------------------------------


@demo_router.post(
    "/alert",
    status_code=202,
    response_model=AlertAccepted | AlertDeduplicated,
    responses={
        200: {"model": AlertDeduplicated},
        429: {"description": "session limit or the global live-incident cap is reached"},
    },
)
async def demo_alert(
    payload: AlertPayload,
    background: BackgroundTasks,
    response: Response,
    services: Services,
    sid: NewSession,
) -> AlertAccepted | AlertDeduplicated:
    """Fire a simulated alert. Under ``DEMO_MODE`` the incident is owned by the caller's session.

    Deduplication is per session: two sessions can run the same alert at the same time, while a
    repeat from one session folds into its own incident. At most ``max_live_incidents`` (50)
    incidents are active across all sessions; past that a new alert gets ``429`` (a repeat of an
    alert that is already running is still deduplicated).
    """
    _dry_run_adapter(services)
    if sid is None:
        return await accept_alert(services, background, response, payload)
    registry = services.demo_sessions
    if registry.at_capacity(sid):
        raise HTTPException(status_code=429, detail="too many incidents in this demo session; reset it")
    limit = registry.max_live_incidents

    async def admit() -> None:
        live = await services.incidents.list_by_states(_LIVE_STATES, limit=limit)
        if len(live) >= limit:
            raise HTTPException(
                status_code=429,
                detail=f"demo is busy: {limit} incidents are live right now. Try again in a minute.",
                headers={"Retry-After": str(FULL_RETRY_AFTER_SECONDS)},
            )

    async with registry.admission:  # count and create as one step, so the cap holds under bursts
        result = await accept_alert(
            services, background, response, payload, scope=session_scope(sid), admit=admit
        )
    if isinstance(result, AlertAccepted):
        registry.claim(sid, result.incident_id)
    return result


def _incident_view(r: IncidentRecord) -> IncidentView:
    return IncidentView(
        incident_id=r.incident_id,
        service_name=r.service_name,
        error_code=r.error_code,
        state=r.state,
        created_at=r.created_at.isoformat(),
        updated_at=r.updated_at.isoformat(),
    )


@demo_router.get("/incidents", response_model=list[IncidentView])
async def demo_incidents(services: Services, sid: Session) -> list[IncidentView]:
    """The caller's incidents, newest first (all incidents without ``DEMO_MODE``)."""
    _dry_run_adapter(services)
    rows = [r for r in await services.incidents.list_recent() if r.incident_id != SYSTEM_INCIDENT_ID]
    return [_incident_view(r) for r in rows if _visible(services, sid, r.incident_id)]


@demo_router.post("/reply", status_code=202)
async def demo_reply(
    payload: DemoReply, background: BackgroundTasks, services: Services, sid: Session
) -> dict[str, str]:
    """Simulate an SMS reply without an SMS gateway. Same parse/resume path as the webhook."""
    _dry_run_adapter(services)
    token = payload.token
    if payload.incident_id is not None:
        incident = await services.incidents.get(payload.incident_id)
        if incident is None or incident.incident_id == SYSTEM_INCIDENT_ID:
            raise HTTPException(status_code=404, detail="incident not found")
        _require_visible(services, sid, incident.incident_id)
        token = incident.token
    elif services.demo_mode:
        active = await services.incidents.get_active_by_token(token or "")
        if active is None:
            raise HTTPException(status_code=404, detail="incident not found")
        _require_visible(services, sid, active.incident_id)
    await handle_reply(services, background, f"{token}-{payload.choice}")
    return {"status": "accepted"}


_OUTBOX_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"^INC-([A-Z0-9]{2})(?: |$)", re.ASCII)


async def _outbox_incident_ids(services: AppServices, messages: list[OutboxMessage]) -> list[UUID | None]:
    """Map each pager text to the newest incident with its token created before it was sent."""
    rows = [r for r in await services.incidents.list_recent() if r.incident_id != SYSTEM_INCIDENT_ID]
    result: list[UUID | None] = []
    for m in messages:
        match = _OUTBOX_TOKEN_RE.match(m.text)
        candidates = (
            [r for r in rows if r.token == match.group(1) and r.created_at <= m.sent_at] if match else []
        )
        result.append(max(candidates, key=lambda r: r.created_at).incident_id if candidates else None)
    return result


@demo_router.get("/outbox", response_model=list[DemoOutboxMessage])
async def demo_outbox(services: Services, sid: Session, limit: int = 20) -> list[DemoOutboxMessage]:
    """Latest dry-run pager messages, newest first (only the caller's under ``DEMO_MODE``)."""
    sms = _dry_run_adapter(services)
    capped = max(1, min(limit, 100))
    newest_first = list(reversed(sms.outbox)) if services.demo_mode else list(reversed(sms.outbox[-capped:]))
    ids = await _outbox_incident_ids(services, newest_first)
    pairs = [
        (m, i)
        for m, i in zip(newest_first, ids, strict=True)
        if not services.demo_mode or (i is not None and _visible(services, sid, i))
    ][:capped]
    return [DemoOutboxMessage(text=m.text, sent_at=m.sent_at.isoformat(), incident_id=i) for m, i in pairs]


class DemoReseedResult(BaseModel):
    status: Literal["ok"] = "ok"
    rows_refreshed: int = 0


@demo_router.post("/reseed", response_model=DemoReseedResult)
async def demo_reseed(services: Services) -> DemoReseedResult:
    """Move the demo logs back inside the 15-minute window. No-op without a database."""
    _dry_run_adapter(services)
    if services.reseed is None:
        return DemoReseedResult()
    try:
        rows = await services.reseed()
    except Exception:
        logger.exception("demo reseed failed")
        raise HTTPException(status_code=503, detail="reseed failed") from None
    return DemoReseedResult(rows_refreshed=rows)


class ResetResult(BaseModel):
    status: Literal["reset"] = "reset"
    #: Incidents that left this session's view.
    cleared: int
    #: Of those, how many were still active and were ended.
    ended: int


@demo_router.post("/reset", response_model=ResetResult)
async def demo_reset(services: Services, sid: Session) -> ResetResult:
    """DEMO_MODE only: forget this session's incidents and Tamper overlay and end any still active.

    Other sessions are untouched. Audit rows are append-only and stay in the database; they just
    stop being reachable from this browser.
    """
    _require_demo_mode(services)
    if sid is None:  # nothing was ever started from this browser
        return ResetResult(cleared=0, ended=0)
    ids = services.demo_sessions.clear_incidents(sid)
    ended = await _end_incidents(services, ids, "demo_reset")
    return ResetResult(cleared=len(ids), ended=ended)


# --- Evidence Panel ------------------------------------------------------------------------------
# Read-only evidence for one incident plus a session-scoped tamper overlay. Nothing here writes to
# the audit store: a tamper only changes the copy of the records that this session verifies.

MAX_EVIDENCE_LOG_LINES: Final[int] = 5
MAX_EVIDENCE_LOG_CHARS: Final[int] = 160
EVENT_TRIPWIRE_PASSED: Final[str] = "TRIPWIRE_PASSED"
EVENT_REMEDIATION_EXECUTED: Final[str] = "REMEDIATION_EXECUTED"
EVENT_INCIDENT_RESOLVED: Final[str] = "INCIDENT_RESOLVED"
TAMPER_KEY: Final[str] = "tampered"


class EvidenceEvent(BaseModel):
    seq: int
    event_type: str
    hash: str
    payload: dict[str, object]
    altered: bool = False


class EvidenceGates(BaseModel):
    tripwire_passed: bool
    step_executed: bool
    confirmation_sent: bool
    audit_committed: bool


class EvidenceChain(BaseModel):
    algorithm: Literal["SHA-256"] = "SHA-256"
    verified: bool
    broken_at: int | None = None
    tampered: bool = False


class EvidencePage(BaseModel):
    text: str | None
    septets: int
    limit: int = PAGER_MAX_CHARS
    source: Literal["AI", "RULE"]


class EvidenceView(BaseModel):
    incident_id: UUID
    service_name: str
    state: IncidentStatus
    events: list[EvidenceEvent]
    gates: EvidenceGates
    chain: EvidenceChain
    page: EvidencePage
    raw_logs: list[str]
    demo_mode: bool


class TamperResult(BaseModel):
    status: Literal["tampered", "restored"]
    seq: int | None = None


def apply_tamper(records: Sequence[AuditRecord], seq: int) -> list[AuditRecord]:
    """Copy of ``records`` where row ``seq`` has an altered payload and its original hash."""
    return [
        r.model_copy(update={"payload": {**r.payload, TAMPER_KEY: True}}) if r.seq == seq else r
        for r in records
    ]


def derive_gates(state: str, event_types: Collection[str], confirmation_sent: bool) -> EvidenceGates:
    """The four resolution gates, derived from audit events and the outbox.

    ``RESOLVED`` is only reachable when all four gates passed, so it implies all of them.
    """
    resolved = state == "RESOLVED"
    return EvidenceGates(
        tripwire_passed=resolved or EVENT_TRIPWIRE_PASSED in event_types,
        step_executed=resolved or EVENT_REMEDIATION_EXECUTED in event_types,
        confirmation_sent=resolved or confirmation_sent,
        audit_committed=resolved or EVENT_INCIDENT_RESOLVED in event_types,
    )


def redact_log_line(line: str) -> str:
    """Remove e-mails, IP addresses and bearer tokens from a raw telemetry line, then bound it."""
    return sanitize_pager_text(line, neutralize_codes=False)[:MAX_EVIDENCE_LOG_CHARS]


async def _known_incident(services: AppServices, incident_id: UUID) -> tuple[str, str, IncidentStatus, datetime]:
    incident = await services.incidents.get(incident_id) if incident_id != SYSTEM_INCIDENT_ID else None
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    return incident.service_name, incident.token, incident.state, incident.created_at


@demo_router.get("/incidents/{incident_id}/evidence", response_model=EvidenceView)
async def demo_evidence(incident_id: UUID, services: Services, sid: Session) -> EvidenceView:
    """Audit events, resolution gates, chain status, page and redacted raw logs for one incident."""
    sms = _dry_run_adapter(services)
    _require_visible(services, sid, incident_id)
    service_name, token, state, created_at = await _known_incident(services, incident_id)
    records = await services.audit.records(incident_id)
    session = services.demo_sessions.get(sid) if sid is not None else None
    tampered_seq = session.tampered.get(incident_id) if session is not None else None
    shown = apply_tamper(records, tampered_seq) if tampered_seq is not None else list(records)
    check = verify_chain(shown)
    events = [
        EvidenceEvent(
            seq=r.seq,
            event_type=r.event_type,
            hash=r.hash,
            payload=_redact(r.payload, token),
            altered=r.seq == tampered_seq,
        )
        for r in shown
    ]
    messages = list(sms.outbox)
    ids = await _outbox_incident_ids(services, messages)
    confirmation = f"INC-{token} RESOLVED"
    mine = [m for m, i in zip(messages, ids, strict=True) if i == incident_id]
    confirmed = any(m.text == confirmation and m.sent_at >= created_at for m in mine)
    page_text = next((m.text for m in mine if m.text != confirmation), None)
    logs: list[str] = []
    if services.raw_logs is not None:
        try:
            logs = [redact_log_line(x) for x in (await services.raw_logs(service_name))[:MAX_EVIDENCE_LOG_LINES]]
        except Exception:
            logger.warning("evidence raw logs unavailable for %s", service_name)
    return EvidenceView(
        incident_id=incident_id,
        service_name=service_name,
        state=state,
        events=events,
        gates=derive_gates(state, {r.event_type for r in records}, confirmed),
        chain=EvidenceChain(verified=check.valid, broken_at=check.broken_at, tampered=tampered_seq is not None),
        page=EvidencePage(
            text=page_text,
            septets=gsm7_septets(page_text) if page_text is not None else 0,
            source=services.summary_source(service_name),
        ),
        raw_logs=logs,
        demo_mode=services.demo_mode,
    )


@demo_router.post("/incidents/{incident_id}/tamper", response_model=TamperResult)
async def demo_tamper(incident_id: UUID, services: Services, sid: Session) -> TamperResult:
    """DEMO_MODE only: alter one audit row in this session's view so the chain no longer verifies."""
    _require_demo_mode(services)
    _require_visible(services, sid, incident_id)
    session = services.demo_sessions.get(sid)
    if session is None:
        raise HTTPException(status_code=404, detail="no demo session")
    await _known_incident(services, incident_id)
    records = await services.audit.records(incident_id)
    if not records:
        raise HTTPException(status_code=404, detail="no audit rows")
    seq = records[len(records) // 2].seq
    session.tampered[incident_id] = seq
    return TamperResult(status="tampered", seq=seq)


@demo_router.delete("/incidents/{incident_id}/tamper", response_model=TamperResult)
async def demo_restore(incident_id: UUID, services: Services, sid: Session) -> TamperResult:
    """DEMO_MODE only: undo this session's tamper for the incident."""
    _require_demo_mode(services)
    session = services.demo_sessions.get(sid)
    if session is not None:
        session.tampered.pop(incident_id, None)
    return TamperResult(status="restored")
