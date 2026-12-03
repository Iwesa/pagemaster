"""DRY_RUN-only demo routes: simulated SMS replies, dry-run outbox and telemetry reseed.

The router is included only when ``DRY_RUN=true``; each handler also 404s unless the SMS
adapter is in dry-run mode, so live mode never exposes demo features.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime
from collections.abc import Collection, Sequence
from typing import Annotated, Final, Literal
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from backend.app.api.app_services import AppServices, Services
from backend.app.api.incidents import _redact
from backend.app.api.replies import handle_reply
from backend.app.services.africastalking_client import AfricasTalkingSmsAdapter
from backend.app.services.guardrails import PAGER_MAX_CHARS, AuditRecord, gsm7_septets, sanitize_pager_text, verify_chain
from backend.app.services.incident_store import SYSTEM_INCIDENT_ID, IncidentStatus
from backend.app.services.sms_common import OutboxMessage

__all__ = [
    "DemoOutboxMessage",
    "EvidenceView",
    "TamperResult",
    "apply_tamper",
    "demo_evidence",
    "demo_restore",
    "demo_tamper",
    "derive_gates",
    "redact_log_line",
    "DemoReply",
    "DemoReseedResult",
    "demo_outbox",
    "demo_reply",
    "demo_reseed",
    "demo_router",
]

logger = logging.getLogger("pagemaster.api")

demo_router = APIRouter(prefix="/api/demo")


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


@demo_router.post("/reply", status_code=202)
async def demo_reply(payload: DemoReply, background: BackgroundTasks, services: Services) -> dict[str, str]:
    """Simulate an SMS reply without an SMS gateway. Same parse/resume path as the webhook."""
    _dry_run_adapter(services)
    token = payload.token
    if payload.incident_id is not None:
        incident = await services.incidents.get(payload.incident_id)
        if incident is None or incident.incident_id == SYSTEM_INCIDENT_ID:
            raise HTTPException(status_code=404, detail="incident not found")
        token = incident.token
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
async def demo_outbox(services: Services, limit: int = 20) -> list[DemoOutboxMessage]:
    """Latest dry-run pager messages, newest first."""
    sms = _dry_run_adapter(services)
    capped = max(1, min(limit, 100))
    messages = list(reversed(sms.outbox[-capped:]))
    ids = await _outbox_incident_ids(services, messages)
    return [
        DemoOutboxMessage(text=m.text, sent_at=m.sent_at.isoformat(), incident_id=i)
        for m, i in zip(messages, ids, strict=True)
    ]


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


# --- Evidence Panel ------------------------------------------------------------------------------
# Read-only evidence for one incident plus a session-scoped tamper overlay. Nothing here writes to
# the audit store: a tamper only changes the copy of the records that this session verifies.

SESSION_HEADER_PATTERN: Final[str] = r"^[A-Za-z0-9-]{8,64}$"
MAX_TAMPER_SESSIONS: Final[int] = 1000
MAX_EVIDENCE_LOG_LINES: Final[int] = 5
MAX_EVIDENCE_LOG_CHARS: Final[int] = 160
EVENT_TRIPWIRE_PASSED: Final[str] = "TRIPWIRE_PASSED"
EVENT_REMEDIATION_EXECUTED: Final[str] = "REMEDIATION_EXECUTED"
EVENT_INCIDENT_RESOLVED: Final[str] = "INCIDENT_RESOLVED"
TAMPER_KEY: Final[str] = "tampered"

SessionId = Annotated[str | None, Header(alias="X-Demo-Session", pattern=SESSION_HEADER_PATTERN)]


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


def _tamper_map(request: Request) -> dict[str, dict[UUID, int]]:
    existing: dict[str, dict[UUID, int]] | None = getattr(request.app.state, "demo_tamper", None)
    if existing is None:
        existing = {}
        request.app.state.demo_tamper = existing
    return existing


def _require_demo_mode(services: AppServices) -> None:
    _dry_run_adapter(services)
    if not services.demo_mode:
        raise HTTPException(status_code=404, detail="not found")


async def _known_incident(services: AppServices, incident_id: UUID) -> tuple[str, str, IncidentStatus, datetime]:
    incident = await services.incidents.get(incident_id) if incident_id != SYSTEM_INCIDENT_ID else None
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    return incident.service_name, incident.token, incident.state, incident.created_at


@demo_router.get("/incidents/{incident_id}/evidence", response_model=EvidenceView)
async def demo_evidence(
    incident_id: UUID, request: Request, services: Services, x_demo_session: SessionId = None
) -> EvidenceView:
    """Audit events, resolution gates, chain status, page and redacted raw logs for one incident."""
    sms = _dry_run_adapter(services)
    service_name, token, state, created_at = await _known_incident(services, incident_id)
    records = await services.audit.records(incident_id)
    tampered_seq = _tamper_map(request).get(x_demo_session or "", {}).get(incident_id)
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
async def demo_tamper(
    incident_id: UUID, request: Request, services: Services, x_demo_session: SessionId = None
) -> TamperResult:
    """DEMO_MODE only: alter one audit row in this session's view so the chain no longer verifies."""
    _require_demo_mode(services)
    if x_demo_session is None:
        raise HTTPException(status_code=422, detail="X-Demo-Session header required")
    await _known_incident(services, incident_id)
    records = await services.audit.records(incident_id)
    if not records:
        raise HTTPException(status_code=404, detail="no audit rows")
    sessions = _tamper_map(request)
    if x_demo_session not in sessions and len(sessions) >= MAX_TAMPER_SESSIONS:
        sessions.pop(next(iter(sessions)))
    seq = records[len(records) // 2].seq
    sessions.setdefault(x_demo_session, {})[incident_id] = seq
    return TamperResult(status="tampered", seq=seq)


@demo_router.delete("/incidents/{incident_id}/tamper", response_model=TamperResult)
async def demo_restore(
    incident_id: UUID, request: Request, services: Services, x_demo_session: SessionId = None
) -> TamperResult:
    """DEMO_MODE only: undo this session's tamper for the incident."""
    _require_demo_mode(services)
    if x_demo_session is None:
        raise HTTPException(status_code=422, detail="X-Demo-Session header required")
    _tamper_map(request).get(x_demo_session, {}).pop(incident_id, None)
    return TamperResult(status="restored")