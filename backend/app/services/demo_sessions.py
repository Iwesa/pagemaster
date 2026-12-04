"""Demo sessions: which incidents belong to which browser (``DEMO_MODE=true`` only).

A session is an opaque random id held in an HTTP-only cookie. The registry maps it to the incidents
that browser created and to its Tamper overlay (Evidence Panel). Everything lives in memory: a
restart forgets all sessions, which is the intended reset for a public demo. Sessions idle for
``ttl_seconds`` (30 minutes by default) are expired by the periodic sweep.

Pure stdlib; the clock is injectable so tests need no sleeping.
"""
from __future__ import annotations

import asyncio
import hashlib
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final
from uuid import UUID

__all__ = [
    "DEFAULT_MAX_INCIDENTS_PER_SESSION",
    "DEFAULT_MAX_LIVE_INCIDENTS",
    "DEFAULT_MAX_SESSIONS",
    "DEFAULT_SESSION_TTL_SECONDS",
    "DEMO_PAGE_RATE_PER_MINUTE",
    "DemoCapacityError",
    "DemoSession",
    "DemoSessions",
    "session_scope",
]

DEFAULT_SESSION_TTL_SECONDS: Final[float] = 30 * 60.0
DEFAULT_MAX_SESSIONS: Final[int] = 500
DEFAULT_MAX_INCIDENTS_PER_SESSION: Final[int] = 20
#: Active (non-terminal) incidents across all sessions; the next alert gets 429 until some finish.
DEFAULT_MAX_LIVE_INCIDENTS: Final[int] = 50
#: Pager rate limit under DEMO_MODE (see ``container.page_rate_limit``). Demo pages only reach an
#: in-memory outbox, and the live-incident cap bounds the load, so the 6 per minute storm limit would
#: only coalesce visitors' pages into a summary they cannot act on.
DEMO_PAGE_RATE_PER_MINUTE: Final[int] = 600


def session_scope(sid: str) -> str:
    """Dedup/DB fingerprint scope of a session: a one-way hash, so the cookie value is never stored."""
    return hashlib.sha256(b"pagemaster-demo-scope\x00" + sid.encode("utf-8")).hexdigest()[:32]


class DemoCapacityError(RuntimeError):
    """Too many sessions, or too many incidents in one session."""


@dataclass(slots=True)
class DemoSession:
    sid: str
    created: float
    touched: float
    #: Incident ids in creation order (a dict keeps the order and gives O(1) membership).
    incidents: dict[UUID, None] = field(default_factory=dict)
    #: Tamper overlay: incident id -> audit ``seq`` altered in this session's view only.
    tampered: dict[UUID, int] = field(default_factory=dict)


class DemoSessions:
    """In-memory registry of demo sessions."""

    def __init__(
        self,
        *,
        ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        max_incidents: int = DEFAULT_MAX_INCIDENTS_PER_SESSION,
        max_live_incidents: int = DEFAULT_MAX_LIVE_INCIDENTS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl = ttl_seconds
        self._max_sessions = max_sessions
        self._max_incidents = max_incidents
        self._max_live = max_live_incidents
        self._clock = clock
        self._sessions: dict[str, DemoSession] = {}
        self._owners: dict[UUID, str] = {}
        #: Serialises "count live incidents, then create one" so the cap holds within this process.
        self.admission = asyncio.Lock()

    @property
    def ttl_seconds(self) -> float:
        return self._ttl

    @property
    def max_live_incidents(self) -> int:
        return self._max_live

    def __len__(self) -> int:
        return len(self._sessions)

    def create(self) -> str:
        """New session id (192 random bits). Raises ``DemoCapacityError`` when the registry is full."""
        if len(self._sessions) >= self._max_sessions:
            raise DemoCapacityError("too many demo sessions")
        sid = secrets.token_urlsafe(24)
        now = self._clock()
        self._sessions[sid] = DemoSession(sid=sid, created=now, touched=now)
        return sid

    def get(self, sid: str | None) -> DemoSession | None:
        """The live session for ``sid`` (touched), or ``None`` when unknown or idle too long."""
        if not sid:
            return None
        session = self._sessions.get(sid)
        if session is None:
            return None
        now = self._clock()
        if now - session.touched >= self._ttl:
            return None  # the sweep removes it; an expired cookie never revives a session
        session.touched = now
        return session

    def owner_of(self, incident_id: UUID) -> str | None:
        return self._owners.get(incident_id)

    def claim(self, sid: str, incident_id: UUID) -> bool:
        """Record that ``sid`` created ``incident_id``. False when the session is full or unknown."""
        session = self._sessions.get(sid)
        if session is None or len(session.incidents) >= self._max_incidents:
            return False
        session.incidents[incident_id] = None
        self._owners[incident_id] = sid
        return True

    def at_capacity(self, sid: str) -> bool:
        """True when ``sid`` already holds the maximum number of incidents."""
        session = self._sessions.get(sid)
        return session is not None and len(session.incidents) >= self._max_incidents

    def incidents_of(self, sid: str) -> list[UUID]:
        """The session's incident ids, oldest first."""
        session = self._sessions.get(sid)
        return list(session.incidents) if session is not None else []

    def owns(self, sid: str, incident_id: UUID) -> bool:
        return self._owners.get(incident_id) == sid

    def pop(self, sid: str) -> DemoSession | None:
        """Forget the session and its incident ownership. Returns it for cleanup, or ``None``."""
        session = self._sessions.pop(sid, None)
        if session is not None:
            for incident_id in session.incidents:
                self._owners.pop(incident_id, None)
        return session

    def clear_incidents(self, sid: str) -> list[UUID]:
        """Drop the session's incidents and tamper overlay but keep the session. Returns the ids."""
        session = self._sessions.get(sid)
        if session is None:
            return []
        ids = list(session.incidents)
        for incident_id in ids:
            self._owners.pop(incident_id, None)
        session.incidents.clear()
        session.tampered.clear()
        return ids

    def expired(self) -> list[str]:
        """Ids of sessions idle for at least ``ttl_seconds``."""
        now = self._clock()
        return [sid for sid, s in self._sessions.items() if now - s.touched >= self._ttl]
