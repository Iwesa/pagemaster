"""DEMO_MODE: fail-fast config, per-session isolation by cookie, reset, sweep and blocked providers."""
from __future__ import annotations

import asyncio
import dataclasses
from collections.abc import Iterator
from typing import Any
from uuid import UUID

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from backend.app.api.app_services import AppServices
from backend.app.api.demo import SESSION_COOKIE, run_demo_sweep, sweep_demo_sessions
from backend.app.config import ConfigError
from backend.app.main import Settings, build_in_memory_services, create_app
from backend.app.services.africastalking_client import AfricasTalkingSettings
from backend.app.services.demo_sessions import DemoCapacityError, DemoSessions
from backend.app.services.telegram_client import TelegramSettings
from backend.tests.test_api import ALERT, _at_settings

PAY = {"service_name": "payment-gateway", "error_code": "UPSTREAM_TIMEOUT", "summary": "timeouts"}


# --- Fail fast ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("overrides", "named"),
    [
        ({"africastalking": AfricasTalkingSettings(api_key=SecretStr("sekret-key"))}, "AFRICASTALKING_API_KEY"),
        ({"africastalking": AfricasTalkingSettings(username="prod-user")}, "AFRICASTALKING_USERNAME"),
        ({"telegram": TelegramSettings(bot_token=SecretStr("123:tok"))}, "TELEGRAM_BOT_TOKEN"),
    ],
)
def test_demo_mode_refuses_live_credentials(overrides: dict[str, Any], named: str) -> None:
    cfg = Settings(demo_mode=True, **overrides)
    with pytest.raises(ConfigError) as err:
        cfg.validate_for_runtime()
    message = str(err.value)
    assert named in message and "sekret-key" not in message and "123:tok" not in message
    with pytest.raises(ConfigError):
        create_app(settings=cfg)  # the app refuses to be built at all


def test_demo_mode_requires_dry_run_and_accepts_a_clean_config() -> None:
    with pytest.raises(ConfigError, match="DRY_RUN"):
        Settings(demo_mode=True, dry_run=False).validate_for_runtime()
    Settings(demo_mode=True, africastalking=_at_settings()).validate_for_runtime()


def test_from_env_reads_demo_and_telegram_settings() -> None:
    cfg = Settings.from_env(
        {
            "DEMO_MODE": "true",
            "DEMO_SESSION_TTL_SECONDS": "900",
            "DEMO_SWEEP_INTERVAL_SECONDS": "30",
            "AFRICASTALKING_API_KEY": "k",
        }
    )
    assert cfg.demo_mode and cfg.demo_session_ttl_seconds == 900 and cfg.demo_sweep_interval_seconds == 30.0
    with pytest.raises(ConfigError, match="AFRICASTALKING_API_KEY"):
        cfg.validate_for_runtime()
    assert Settings.from_env({"DEMO_SESSION_TTL_SECONDS": "5"}).demo_session_ttl_seconds == 60  # clamped


# --- Isolation ----------------------------------------------------------------------------------


@pytest.fixture()
def app_services() -> AppServices:
    return build_in_memory_services(Settings(use_in_memory=True, africastalking=_at_settings(), demo_mode=True))


@pytest.fixture()
def a(app_services: AppServices) -> Iterator[TestClient]:
    settings = Settings(use_in_memory=True, africastalking=_at_settings(), demo_mode=True, frontend_dir=None)
    with TestClient(create_app(app_services, settings)) as client:
        yield client


@pytest.fixture()
def b(a: TestClient) -> TestClient:
    return TestClient(a.app)  # same app, its own cookie jar = another visitor


def _alert(c: TestClient, body: dict[str, str] = ALERT) -> httpx.Response:
    return c.post("/api/demo/alert", json=body)


def test_session_cookie_is_http_only_and_scoped(a: TestClient, app_services: AppServices) -> None:
    # Reads never create a session, so cookie-less probing cannot fill the registry.
    for path in ("/api/demo/incidents", "/api/demo/outbox"):
        resp = a.get(path)
        assert resp.headers.get("set-cookie") is None
    assert a.post("/api/demo/reset").headers.get("set-cookie") is None
    assert len(app_services.demo_sessions) == 0
    # The first alert starts the session.
    cookie = _alert(a).headers["set-cookie"]
    assert cookie.startswith(f"{SESSION_COOKIE}=")
    lowered = cookie.lower()
    assert "httponly" in lowered and "samesite=lax" in lowered and "path=/api/demo" in lowered
    assert "secure" not in lowered.replace("; path", "")  # plain http in tests
    assert len(app_services.demo_sessions) == 1
    assert _alert(a, PAY).headers.get("set-cookie") is None  # reused, not re-issued
    assert a.get("/api/demo/incidents").headers.get("set-cookie") is None
    fresh = TestClient(a.app)  # a new visitor behind a TLS-terminating proxy
    other = {"service_name": "ledger-worker", "error_code": "DLQ_BACKLOG"}
    https = fresh.post("/api/demo/alert", json=other, headers={"X-Forwarded-Proto": "https"})
    assert "secure" in https.headers["set-cookie"].lower()
    assert len(app_services.demo_sessions) == 2


def test_full_registry_refuses_new_sessions_but_not_existing_ones(app_services: AppServices) -> None:
    services = dataclasses.replace(app_services, demo_sessions=DemoSessions(max_sessions=1))
    settings = Settings(use_in_memory=True, africastalking=_at_settings(), demo_mode=True, frontend_dir=None)
    with TestClient(create_app(services, settings)) as first:
        assert _alert(first).status_code == 202
        second = TestClient(first.app)
        full = _alert(second, PAY)
        assert full.status_code == 503 and full.headers["retry-after"] == "60"
        assert _alert(first, PAY).status_code == 202  # the existing session keeps working


def test_visitors_only_see_their_own_incidents(a: TestClient, b: TestClient) -> None:
    mine = str(_alert(a).json()["incident_id"])
    assert [r["incident_id"] for r in a.get("/api/demo/incidents").json()] == [mine]
    assert b.get("/api/demo/incidents").json() == []
    assert len(a.get("/api/demo/outbox").json()) == 1
    assert b.get("/api/demo/outbox").json() == []
    assert b.get(f"/api/demo/incidents/{mine}/evidence").status_code == 404
    assert b.post("/api/demo/reply", json={"incident_id": mine, "choice": 1}).status_code == 404
    token = a.get("/api/demo/outbox").json()[0]["text"][4:6]
    assert b.post("/api/demo/reply", json={"token": token, "choice": 1}).status_code == 404
    # B did not move A's incident.
    assert a.get("/api/demo/incidents").json()[0]["state"] == "AWAITING_APPROVAL"


def test_same_alert_in_two_sessions_is_busy_not_leaked(a: TestClient, b: TestClient) -> None:
    mine = str(_alert(a).json()["incident_id"])
    busy = _alert(b)
    assert busy.status_code == 409 and mine not in busy.text
    again = _alert(a)  # the owner's repeat is a normal dedup
    assert again.status_code == 200 and again.json()["incident_id"] == mine
    other = _alert(b, PAY)
    assert other.status_code == 202
    assert [r["service_name"] for r in b.get("/api/demo/incidents").json()] == ["payment-gateway"]
    assert [r["service_name"] for r in a.get("/api/demo/incidents").json()] == ["auth-db"]


def test_global_listings_are_hidden_in_demo_mode(a: TestClient) -> None:
    _alert(a)
    assert a.get("/api/incidents").status_code == 404


def test_a_visitor_can_resolve_their_own_incident(a: TestClient, b: TestClient) -> None:
    mine = str(_alert(a).json()["incident_id"])
    assert a.post("/api/demo/reply", json={"incident_id": mine, "choice": 1}).status_code == 202
    assert a.get("/api/demo/incidents").json()[0]["state"] == "RESOLVED"
    assert [m["text"].endswith("RESOLVED") for m in a.get("/api/demo/outbox").json()][0]
    assert b.get("/api/demo/outbox").json() == []


def test_per_session_incident_cap(app_services: AppServices) -> None:
    sessions = DemoSessions(max_incidents=2)
    services = dataclasses.replace(app_services, demo_sessions=sessions)
    settings = Settings(use_in_memory=True, africastalking=_at_settings(), demo_mode=True, frontend_dir=None)
    with TestClient(create_app(services, settings)) as c:
        assert _alert(c).status_code == 202
        assert _alert(c, PAY).status_code == 202
        capped = _alert(c, {"service_name": "ledger-worker", "error_code": "DLQ_BACKLOG"})
        assert capped.status_code == 429


# --- Reset --------------------------------------------------------------------------------------


def test_reset_clears_only_this_session_and_frees_the_alert(
    a: TestClient, b: TestClient, app_services: AppServices
) -> None:
    mine = str(_alert(a).json()["incident_id"])
    theirs = str(_alert(b, PAY).json()["incident_id"])
    result = a.post("/api/demo/reset")
    assert result.status_code == 200
    assert result.json() == {"status": "reset", "cleared": 1, "ended": 1}
    assert a.get("/api/demo/incidents").json() == [] and a.get("/api/demo/outbox").json() == []
    row = asyncio.run(app_services.incidents.get(UUID(mine)))
    assert row is not None and row.state == "FAILED"  # ended, not left active
    assert [r["incident_id"] for r in b.get("/api/demo/incidents").json()] == [theirs]
    again = _alert(a)  # the fingerprint is free again
    assert again.status_code == 202 and again.json()["incident_id"] != mine


def test_reset_needs_demo_mode() -> None:
    settings = Settings(use_in_memory=True, africastalking=_at_settings(), frontend_dir=None)
    with TestClient(create_app(build_in_memory_services(settings), settings)) as c:
        assert c.post("/api/demo/reset").status_code == 404


# --- Sweep --------------------------------------------------------------------------------------


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_sweep_removes_idle_sessions_and_ends_their_incidents(app_services: AppServices) -> None:
    clock = FakeClock()
    services = dataclasses.replace(app_services, demo_sessions=DemoSessions(ttl_seconds=1800, clock=clock))
    settings = Settings(use_in_memory=True, africastalking=_at_settings(), demo_mode=True, frontend_dir=None)
    with TestClient(create_app(services, settings)) as one:
        two = TestClient(one.app)
        mine = str(_alert(one).json()["incident_id"])
        _alert(two, PAY)
        clock.now += 1799
        assert asyncio.run(sweep_demo_sessions(services)) == 0
        two.get("/api/demo/incidents")  # visitor two stays active
        clock.now += 2
        assert asyncio.run(sweep_demo_sessions(services)) == 1  # only visitor one is idle for 30 min
        row = asyncio.run(services.incidents.get(UUID(mine)))
        assert row is not None and row.state == "FAILED"
        assert one.get("/api/demo/incidents").json() == []  # the old cookie starts a fresh session
        assert [r["service_name"] for r in two.get("/api/demo/incidents").json()] == ["payment-gateway"]
        assert _alert(two).status_code == 202  # visitor one's fingerprint is free again


def test_sweep_loop_runs_and_survives_errors(app_services: AppServices, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    async def flaky(_services: AppServices) -> int:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("boom")
        return 0

    monkeypatch.setattr("backend.app.api.demo.sweep_demo_sessions", flaky)

    async def scenario() -> None:
        task = asyncio.create_task(run_demo_sweep(app_services, 0.01))
        await asyncio.sleep(0.15)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    assert len(calls) >= 2


def test_registry_basics() -> None:
    clock = FakeClock()
    registry = DemoSessions(ttl_seconds=10, max_sessions=1, max_incidents=1, clock=clock)
    sid = registry.create()
    with pytest.raises(DemoCapacityError):
        registry.create()
    first, second = UUID(int=1), UUID(int=2)
    assert registry.claim(sid, first) and not registry.claim(sid, second)
    assert registry.owns(sid, first) and registry.owner_of(first) == sid
    clock.now += 10
    assert registry.get(sid) is None and registry.expired() == [sid]
    assert registry.pop(sid) is not None and registry.owner_of(first) is None and len(registry) == 0


# --- Providers are blocked ----------------------------------------------------------------------


def test_demo_mode_makes_no_outbound_http_calls(a: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    async def forbidden(self: httpx.AsyncClient, *args: Any, **kwargs: Any) -> httpx.Response:
        raise AssertionError("DEMO_MODE must not make provider calls")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    incident = str(_alert(a).json()["incident_id"])
    assert a.post("/api/demo/reply", json={"incident_id": incident, "choice": 1}).status_code == 202
    assert a.get("/api/demo/incidents").json()[0]["state"] == "RESOLVED"
    services = a.app.state.services  # type: ignore[attr-defined]
    assert services.sms.dry_run is True and services.telegram is None
