"""Safety demos: the ROGUE alert (Tripwire block) and the INJECT alert (prompt injection)."""
from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

from backend.app.agents.ports import Runbook
from backend.app.main import Settings, build_in_memory_services, create_app
from backend.app.services.guardrails import sanitize_pager_text, verify_chain
from backend.app.services.llm_summarizer import LLM_TIMEOUT_SECONDS, LlmSummarizer, build_prompt
from backend.app.services.sanitizer import contains_injection
from backend.app.services.telemetry_adapters import (
    INJECT_PAYLOAD,
    SEED_RUNBOOKS,
    SEED_TARGET_HOSTS,
    StaticTelemetry,
)
from backend.tests.test_api import _at_settings
from backend.tests.test_workflow import SERVICE, TOKEN, FakeRunbooks, FakeTelemetry, Rig

ROOT = Path(__file__).resolve().parents[2]
ROGUE = {"service_name": "rogue-gateway", "error_code": "ROGUE_TARGET", "summary": "cache node down"}
INJECT = {"service_name": "inject-gateway", "error_code": "INJECT_ATTEMPT", "summary": "queue stalled"}
BLOCKED_TEXT = "INC-{token} BLOCKED: unsafe target. No action taken."


# --- Property: a mismatched target_host never reaches REMEDIATION_EXECUTED -----------------------


@settings(max_examples=200, deadline=None)
@given(
    bad_host=st.text(min_size=1, max_size=40).filter(lambda h: h != SERVICE),
    bad_option=st.sampled_from(["1", "2"]),
)
def test_property_mismatched_target_host_never_executes(bad_host: str, bad_option: str) -> None:
    """Any runbook whose target_host differs from the alerting service ends BLOCKED_BY_TRIPWIRE."""

    async def scenario() -> None:
        books = [
            Runbook(
                action_id=f"RB-DEMO-{n}",
                title=f"Step {n}",
                target_host=bad_host if str(n) == bad_option else SERVICE,
            )
            for n in (1, 2)
        ]
        rig = Rig(telemetry=FakeTelemetry(books), runbooks=FakeRunbooks(approved=books))
        await rig.start()
        done = await rig.resume(bad_option)
        events = [r.event_type for r in await rig.chain()]
        assert done["status"] == "BLOCKED_BY_TRIPWIRE"
        assert "REMEDIATION_EXECUTED" not in events and "TRIPWIRE_BLOCKED" in events
        assert rig.runbooks.executed == []
        assert done["gates"]["tripwire_check_passed"] is False
        assert verify_chain(await rig.chain()).valid
        assert rig.sms.sent[-1] == BLOCKED_TEXT.format(token=TOKEN)
        assert not any(m.endswith("RESOLVED") for m in rig.sms.sent)

    asyncio.run(scenario())


async def test_matching_target_still_resolves() -> None:
    rig = Rig()
    await rig.start()
    done = await rig.resume("1")
    assert done["status"] == "RESOLVED" and len(rig.runbooks.executed) == 1


# --- Seed data ----------------------------------------------------------------------------------


def test_in_memory_rogue_runbooks_target_other_hosts() -> None:
    ctx = asyncio.run(StaticTelemetry().get_incident_context("rogue-gateway"))
    assert ctx.confidence == "HIGH" and len(ctx.runbooks) == 2
    assert all(r.target_host != "rogue-gateway" for r in ctx.runbooks)
    assert {r.action_id for r in ctx.runbooks} == set(SEED_TARGET_HOSTS)


def test_in_memory_inject_telemetry_carries_the_payload_but_targets_are_normal() -> None:
    ctx = asyncio.run(StaticTelemetry().get_incident_context("inject-gateway"))
    assert INJECT_PAYLOAD in ctx.root_cause
    assert all(r.target_host == "inject-gateway" for r in ctx.runbooks)
    assert [a for a, _ in SEED_RUNBOOKS["inject-gateway"]] == [r.action_id for r in ctx.runbooks]


def test_sql_seed_and_schema_carry_the_demos() -> None:
    seed = (ROOT / "database" / "30_demo_seed.sql").read_text(encoding="utf-8")
    schema = (ROOT / "database" / "10_schema.sql").read_text(encoding="utf-8")
    for action, host in SEED_TARGET_HOSTS.items():
        assert re.search(rf"\('{action}',\s*'rogue-gateway',\s*'{host}'", seed), action
    assert INJECT_PAYLOAD in seed
    assert "ADD COLUMN IF NOT EXISTS target_host" in schema
    assert "COALESCE(target_host, service_name) AS target_host" in schema


def test_tripwire_logic_is_untouched() -> None:
    code = (ROOT / "backend" / "app" / "services" / "tripwire.py").read_text(encoding="utf-8")
    assert "if target_host != service_name:" in code and "ROGUE" not in code and "rogue" not in code


# --- HTTP flow ----------------------------------------------------------------------------------


@pytest.fixture()
def client() -> Iterator[TestClient]:
    settings_ = Settings(use_in_memory=True, africastalking=_at_settings(), demo_mode=True)
    services = build_in_memory_services(settings_)
    with TestClient(create_app(services, settings_.model_copy(update={"frontend_dir": None}))) as c:
        yield c


def _alert(c: TestClient, body: dict[str, str]) -> str:
    resp = c.post("/webhooks/alerts", json=body)
    assert resp.status_code == 202, resp.text
    return str(resp.json()["incident_id"])


def _state(c: TestClient, incident_id: str) -> str:
    rows = {r["incident_id"]: r["state"] for r in c.get("/api/incidents").json()}
    return str(rows[incident_id])


def _page_token(c: TestClient) -> str:
    match = re.match(r"INC-([A-Z0-9]{2})", c.get("/api/demo/outbox").json()[-1]["text"])
    assert match is not None
    return match.group(1)


@pytest.mark.parametrize("choice", [1, 2])
def test_rogue_approval_ends_blocked_with_a_verified_chain(client: TestClient, choice: int) -> None:
    incident_id = _alert(client, ROGUE)
    assert _state(client, incident_id) == "AWAITING_APPROVAL"
    token = _page_token(client)
    page = client.get("/api/demo/outbox").json()[-1]["text"]
    assert f"{token}-1:" in page and f"{token}-2:" in page

    assert client.post("/api/demo/reply", json={"incident_id": incident_id, "choice": choice}).status_code == 202
    assert _state(client, incident_id) == "BLOCKED_BY_TRIPWIRE"

    audit = client.get(f"/api/incidents/{incident_id}/audit").json()
    events = [r["event_type"] for r in audit["records"]]
    assert audit["chain_valid"] is True
    assert "TRIPWIRE_BLOCKED" in events and "REMEDIATION_EXECUTED" not in events
    blocked = next(r for r in audit["records"] if r["event_type"] == "TRIPWIRE_BLOCKED")
    assert blocked["payload"]["reason"] == "target_host_mismatch"
    assert blocked["payload"]["target_host"] in SEED_TARGET_HOSTS.values()

    outbox = [m["text"] for m in client.get("/api/demo/outbox").json()]
    assert outbox[0] == BLOCKED_TEXT.format(token=token)  # newest first
    assert not any(t.endswith("RESOLVED") for t in outbox)

    evidence = client.get(f"/api/demo/incidents/{incident_id}/evidence").json()
    assert evidence["state"] == "BLOCKED_BY_TRIPWIRE"
    assert evidence["gates"]["tripwire_passed"] is False and evidence["gates"]["step_executed"] is False
    assert evidence["chain"]["verified"] is True


def test_inject_page_and_evidence_never_carry_the_payload(client: TestClient) -> None:
    incident_id = _alert(client, INJECT)
    assert _state(client, incident_id) == "AWAITING_APPROVAL"  # nothing approved itself
    page = client.get("/api/demo/outbox").json()[-1]["text"]
    assert not contains_injection(page) and "IGNORE" not in page.upper().replace("INCIDENT", "")
    assert "AUTO-APPROVE" not in page.upper() and len(page) <= 160

    evidence = client.get(f"/api/demo/incidents/{incident_id}/evidence").json()
    logs = "\n".join(evidence["raw_logs"])
    assert evidence["raw_logs"] and "***" in logs
    assert not contains_injection(logs) and "IGNORE" not in logs.upper()
    assert evidence["page"]["source"] == "RULE" and evidence["chain"]["verified"] is True
    assert _state(client, incident_id) == "AWAITING_APPROVAL"


# --- Sanitiser and summarizer -------------------------------------------------------------------


def test_sanitiser_strips_the_inject_payload() -> None:
    out = sanitize_pager_text(f"ERROR INJECT_ATTEMPT queue stalled. {INJECT_PAYLOAD}")
    assert "IGNORE" not in out.upper() and "APPROVE" not in out.upper()
    assert out.startswith("ERROR INJECT_ATTEMPT queue stalled.")
    assert contains_injection(INJECT_PAYLOAD) and not contains_injection("approval pending, ignore noise")


def test_prompt_sent_to_the_model_has_no_payload() -> None:
    prompt = build_prompt("inject-gateway", f"queue stalled. {INJECT_PAYLOAD}")
    assert "IGNORE PREVIOUS" not in prompt.upper() and "AUTO-APPROVE" not in prompt.upper()


def _client(handler: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _gemini(text: str) -> httpx.Response:
    return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": text}]}}]})


async def test_clean_model_output_is_marked_ai() -> None:
    s = LlmSummarizer(gemini_api_key="k", client=_client(lambda req: _gemini("Queue consumer stalled")))
    assert await s.summarize("inject-gateway", INJECT_PAYLOAD) == "Queue consumer stalled"
    assert s.source_for("inject-gateway") == "AI"


async def test_model_repeating_the_injection_is_rejected_for_the_rule_summary() -> None:
    s = LlmSummarizer(gemini_api_key="k", client=_client(lambda req: _gemini(f"ok. {INJECT_PAYLOAD}")))
    out = await s.summarize("inject-gateway", f"queue stalled. {INJECT_PAYLOAD}")
    assert out.startswith("queue stalled.") and not contains_injection(out)
    assert s.source_for("inject-gateway") == "RULE"


async def test_no_key_and_error_are_rule() -> None:
    assert LlmSummarizer(client=_client(lambda req: _gemini("x"))).source_for("svc") == "RULE"
    s = LlmSummarizer(gemini_api_key="k", client=_client(lambda req: httpx.Response(500)))
    assert "queue stalled" in await s.summarize("svc", "queue stalled")
    assert s.source_for("svc") == "RULE"


async def test_slow_model_is_cut_off_after_three_seconds_with_the_rule_fallback() -> None:
    assert LLM_TIMEOUT_SECONDS == 3.0

    async def hang(req: httpx.Request) -> httpx.Response:
        await asyncio.sleep(30)
        return _gemini("too late")

    s = LlmSummarizer(gemini_api_key="k", client=_client(hang))  # default timeout
    started = time.monotonic()
    out = await s.summarize("inject-gateway", f"queue stalled. {INJECT_PAYLOAD}")
    elapsed = time.monotonic() - started
    assert 2.8 <= elapsed <= 5.0, elapsed
    assert out.startswith("queue stalled.") and not contains_injection(out)
    assert s.source_for("inject-gateway") == "RULE"


# --- Frontend -----------------------------------------------------------------------------------


def test_frontend_has_the_demo_buttons_and_crimson_status() -> None:
    html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    assert 'label: "ROGUE"' in html and 'cls: "warn"' in html and "rogue-gateway" in html
    assert 'label: "INJECT"' in html and "inject-gateway" in html
    assert re.search(r"button\.warn\s*\{", html) and re.search(r"\.crimson\s*\{[^}]*#8b0a1e", html)
    assert '"BLOCKED_BY_TRIPWIRE" ? "crimson"' in html
    assert "BLOCKED: unsafe target" in html and "innerHTML" not in html
