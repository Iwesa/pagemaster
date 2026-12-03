"""Evidence Panel routes, /readyz ``secret_required`` and static checks on ``frontend/index.html``."""
from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from backend.app.api.demo import apply_tamper, derive_gates, redact_log_line
from backend.app.main import Settings, build_in_memory_services, create_app
from backend.app.services.guardrails import AuditLogger, verify_chain
from backend.tests.test_api import ALERT, _at_settings

ROOT = Path(__file__).resolve().parents[2]
HTML = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
SESSION_A = "session-aaaaaaaa"
SESSION_B = "session-bbbbbbbb"
FORMER_BRAND = "".join(["moto", "rola"])  # built at runtime so no file or bytecode contains the word


def _client(*, demo_mode: bool, alert_secret: str = "") -> Iterator[TestClient]:
    settings = Settings(
        use_in_memory=True, africastalking=_at_settings(), demo_mode=demo_mode, alert_webhook_secret=alert_secret
    )
    services = build_in_memory_services(settings)
    with TestClient(create_app(services, settings.model_copy(update={"frontend_dir": None}))) as c:
        yield c


@pytest.fixture()
def client() -> Iterator[TestClient]:
    yield from _client(demo_mode=True)


@pytest.fixture()
def plain_client() -> Iterator[TestClient]:
    yield from _client(demo_mode=False)


def _incident_id(c: TestClient) -> str:
    resp = c.post("/webhooks/alerts", json=ALERT)
    assert resp.status_code == 202
    return str(resp.json()["incident_id"])


def _resolve(c: TestClient) -> str:
    incident_id = _incident_id(c)
    assert c.post("/api/demo/reply", json={"incident_id": incident_id, "choice": 1}).status_code == 202
    return incident_id


def _evidence(c: TestClient, incident_id: str, session: str | None = None) -> dict[str, Any]:
    headers = {"X-Demo-Session": session} if session else {}
    resp = c.get(f"/api/demo/incidents/{incident_id}/evidence", headers=headers)
    assert resp.status_code == 200, resp.text
    body: dict[str, Any] = resp.json()
    return body


def test_evidence_for_resolved_incident(client: TestClient) -> None:
    body = _evidence(client, _resolve(client))
    assert body["state"] == "RESOLVED"
    assert body["gates"] == {
        "tripwire_passed": True,
        "step_executed": True,
        "confirmation_sent": True,
        "audit_committed": True,
    }
    assert body["chain"] == {"algorithm": "SHA-256", "verified": True, "broken_at": None, "tampered": False}
    assert [e["seq"] for e in body["events"]] == list(range(len(body["events"])))
    assert "INCIDENT_RESOLVED" in [e["event_type"] for e in body["events"]]
    assert body["page"]["limit"] == 160 and 0 < body["page"]["septets"] <= 160
    assert body["page"]["source"] == "RULE"
    assert body["demo_mode"] is True


def test_evidence_never_exposes_reply_tokens(client: TestClient) -> None:
    incident_id = _resolve(client)
    token = re.match(r"INC-([A-Z0-9]{2})", client.get("/api/demo/outbox").json()[-1]["text"])
    assert token is not None
    events = _evidence(client, incident_id)["events"]
    dumped = str(events)
    assert f"'token': '{token.group(1)}'" not in dumped
    assert all("token" not in e["payload"] for e in events)


def test_evidence_awaiting_has_pending_gates(client: TestClient) -> None:
    body = _evidence(client, _incident_id(client))
    assert body["state"] == "AWAITING_APPROVAL"
    assert not any(body["gates"].values())
    assert body["page"]["text"] is not None


def test_raw_logs_are_redacted(client: TestClient) -> None:
    lines = _evidence(client, _incident_id(client))["raw_logs"]
    assert lines
    joined = "\n".join(lines)
    assert "10.0.4.17" not in joined and "ops@example.com" not in joined and "abcdef1234567890" not in joined


def test_tamper_flips_chain_for_that_session_only(client: TestClient) -> None:
    incident_id = _resolve(client)
    resp = client.post(f"/api/demo/incidents/{incident_id}/tamper", headers={"X-Demo-Session": SESSION_A})
    assert resp.status_code == 200 and resp.json()["status"] == "tampered"
    broken = _evidence(client, incident_id, SESSION_A)
    assert broken["chain"]["verified"] is False and broken["chain"]["tampered"] is True
    assert broken["chain"]["broken_at"] == resp.json()["seq"]
    assert [e["altered"] for e in broken["events"]].count(True) == 1
    assert _evidence(client, incident_id, SESSION_B)["chain"]["verified"] is True
    assert _evidence(client, incident_id)["chain"]["verified"] is True
    # The stored chain was never touched.
    assert client.get(f"/api/incidents/{incident_id}/audit").json()["chain_valid"] is True
    restored = client.delete(f"/api/demo/incidents/{incident_id}/tamper", headers={"X-Demo-Session": SESSION_A})
    assert restored.json() == {"status": "restored", "seq": None}
    assert _evidence(client, incident_id, SESSION_A)["chain"]["verified"] is True


def test_tamper_needs_demo_mode_and_session(client: TestClient, plain_client: TestClient) -> None:
    incident_id = _resolve(plain_client)
    url = f"/api/demo/incidents/{incident_id}/tamper"
    assert plain_client.post(url, headers={"X-Demo-Session": SESSION_A}).status_code == 404
    assert plain_client.delete(url, headers={"X-Demo-Session": SESSION_A}).status_code == 404
    assert _evidence(plain_client, incident_id)["demo_mode"] is False
    own = f"/api/demo/incidents/{_incident_id(client)}/tamper"
    assert client.post(own).status_code == 422
    assert client.post(own, headers={"X-Demo-Session": "x"}).status_code == 422


def test_evidence_unknown_incident_is_404(client: TestClient) -> None:
    assert client.get("/api/demo/incidents/00000000-0000-0000-0000-000000000000/evidence").status_code == 404
    assert client.get("/api/demo/incidents/00000000-0000-0000-0000-000000000001/evidence").status_code == 404


def test_readyz_secret_required_only_when_configured() -> None:
    for body in _ready(alert_secret=""):
        assert "secret_required" not in body
    for body in _ready(alert_secret="s3cret-value"):
        assert body["secret_required"] is True
        assert "s3cret-value" not in str(body)


def _ready(alert_secret: str) -> Iterator[dict[str, Any]]:
    for c in _client(demo_mode=False, alert_secret=alert_secret):
        yield c.get("/readyz").json()


def test_pure_helpers() -> None:
    log = AuditLogger(__import__("uuid").uuid4())
    for event in ("A", "B", "C"):
        log.append(event, {"n": event})
    assert verify_chain(apply_tamper(log.records, 1)).broken_at == 1
    assert derive_gates("RESOLVED", set(), False).confirmation_sent is True
    assert derive_gates("EXECUTING", {"TRIPWIRE_PASSED"}, False).step_executed is False
    assert "a@b.co" not in redact_log_line("mail a@b.co from 10.1.2.3 Bearer abcdefghijklmnop1234")


# --- static checks on frontend/index.html -------------------------------------------------------


def test_branding_and_licence() -> None:
    assert "PAGEMASTER // ADVISOR-1" in HTML
    assert re.search(r"<title>[^<]*PAGEMASTER // ADVISOR-1", HTML)
    for path in (ROOT / "README.md", ROOT / "LICENSE", ROOT / "frontend" / "index.html"):
        assert FORMER_BRAND not in path.read_text(encoding="utf-8").lower()
    assert "Copyright (c) 2026 Pagemaster Contributors" in (ROOT / "LICENSE").read_text(encoding="utf-8")


def test_wrapping_rules() -> None:
    assert "word-break: break-all" not in HTML and "word-break:break-all" not in HTML
    assert re.search(r"\.msg\s*\{[^}]*overflow-wrap:\s*break-word", HTML)
    anywhere = re.findall(r"([^{}]+)\{[^}]*overflow-wrap:\s*anywhere", HTML)
    assert anywhere, "hash/token rule missing"
    for selector in anywhere:
        assert all(part.strip() in {".hash", ".tok"} for part in selector.split(",")), selector
    assert re.search(r"\.list\s*\{[^}]*display:\s*grid[^}]*grid-template-columns", HTML)


def test_accessibility_and_safe_dom() -> None:
    assert "innerHTML" not in HTML and "http://" not in HTML and "https://" not in HTML
    assert HTML.count('aria-live="polite"') >= 4
    assert ":focus-visible" in HTML
    assert 'aria-expanded' in HTML and 'aria-controls="evidence"' in HTML
    for name in ("tripwire_passed", "step_executed", "confirmation_sent", "audit_committed"):
        assert name in HTML
    for text in ("CHAIN VERIFIED", "CHAIN BROKEN", "Tamper", "secret_required", "X-Demo-Session"):
        assert text in HTML
    assert "3000" in HTML  # confirmation hold
