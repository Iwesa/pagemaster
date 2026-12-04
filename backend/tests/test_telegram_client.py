"""Telegram channel: update filtering (allowed chat AND user, private only), sending, config and webhook."""
from __future__ import annotations

import asyncio
import dataclasses
import json
import re
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import SecretStr

from backend.app.agents.ports import SmsPort
from backend.app.config import ConfigError
from backend.app.main import Settings, build_in_memory_services, create_app
from backend.app.services.africastalking_client import SmsSendError
from backend.app.services.sms_common import PagerInvariantError
from backend.app.services.telegram_client import (
    TelegramClient,
    TelegramConfigError,
    TelegramSettings,
    mask_id,
    parse_positive_id,
)
from backend.tests.test_api import ALERT, _at_settings

TOKEN = "123456:SECRET-bot-token"
CHAT = 424242
USER = 424242
SECRET = "hook-secret_1"


def cfg(**kw: Any) -> TelegramSettings:
    base: dict[str, Any] = {
        "bot_token": SecretStr(TOKEN),
        "allowed_chat_id": str(CHAT),
        "allowed_user_id": str(USER),
        "webhook_secret": SecretStr(SECRET),
    }
    return TelegramSettings(**{**base, **kw})


def msg(*, chat_id: int = CHAT, user_id: int = USER, chat_type: str = "private", text: str = "AB-1",
        is_bot: bool = False, update_id: int = 1, key: str = "message") -> dict[str, Any]:
    return {
        "update_id": update_id,
        key: {
            "message_id": 7,
            "chat": {"id": chat_id, "type": chat_type},
            "from": {"id": user_id, "is_bot": is_bot, "first_name": "Eng"},
            "text": text,
        },
    }


def client(**kw: Any) -> TelegramClient:
    return TelegramClient(cfg(), dry_run=True, **kw)


# --- inbound filtering -------------------------------------------------------------------------


def test_implements_the_channel_port() -> None:
    assert isinstance(client(), SmsPort)


def test_accepts_only_the_allowed_private_user_and_chat() -> None:
    verdict = client().classify_update(msg(text="AB-1"))
    assert (verdict.kind, verdict.text, verdict.update_id) == ("accept", "AB-1", 1)


@pytest.mark.parametrize("chat_type", ["group", "supergroup", "channel"])
def test_group_chats_are_ignored_even_from_the_allowed_user(chat_type: str) -> None:
    assert client().classify_update(msg(chat_type=chat_type)).kind == "ignore"
    assert client().classify_update(msg(chat_type=chat_type, chat_id=-100123)).kind == "ignore"


@pytest.mark.parametrize(
    "update",
    [
        msg(user_id=USER + 1),  # right chat, wrong user
        msg(chat_id=CHAT + 1),  # right user, wrong chat
        msg(chat_id=CHAT + 1, user_id=USER + 1),
        msg(is_bot=True),
    ],
)
def test_both_ids_must_match_otherwise_reject(update: dict[str, Any]) -> None:
    verdict = client().classify_update(update)
    assert verdict.kind == "reject" and verdict.text == ""


def test_reject_reports_a_masked_sender_only() -> None:
    verdict = client().classify_update(msg(user_id=987654321))
    assert verdict.sender == "***321" == mask_id(987654321)


@pytest.mark.parametrize(
    "update",
    [
        msg(key="edited_message"),
        msg(key="channel_post"),
        {"update_id": 5, "callback_query": {"id": "1"}},
        {"update_id": 6},
        {},
        [],
        None,
        "text",
        {"update_id": 1, "message": "nope"},
        {"update_id": 1, "message": {"chat": "x"}},
        msg(text=""),
        msg(text="x" * 257),
        {"update_id": 1, "message": {"chat": {"id": CHAT, "type": "private"}, "from": {"id": USER}}},
    ],
)
def test_other_updates_are_ignored_and_never_raise(update: object) -> None:
    assert client().classify_update(update).kind in {"ignore", "reject"}
    assert client().classify_update(update).kind != "accept"


def test_booleans_are_not_ids() -> None:
    update = msg()
    update["message"]["from"]["id"] = True
    update["message"]["chat"]["id"] = True
    assert client().classify_update(update).kind == "reject"


@settings(max_examples=200, deadline=None)
@given(
    chat_id=st.integers(min_value=-(10**12), max_value=10**12),
    user_id=st.integers(min_value=-(10**12), max_value=10**12),
    chat_type=st.sampled_from(["private", "group", "supergroup", "channel", "sender", ""]),
    is_bot=st.booleans(),
)
def test_property_only_the_exact_private_pair_is_accepted(
    chat_id: int, user_id: int, chat_type: str, is_bot: bool
) -> None:
    """Any update that is not (private, allowed chat, allowed user, human) is never accepted."""
    verdict = client().classify_update(msg(chat_id=chat_id, user_id=user_id, chat_type=chat_type, is_bot=is_bot))
    exact = chat_type == "private" and chat_id == CHAT and user_id == USER and not is_bot
    assert (verdict.kind == "accept") == exact
    if chat_type != "private":
        assert verdict.kind == "ignore"  # groups leave no trace


def test_parse_positive_id() -> None:
    assert parse_positive_id(" 42 ") == 42
    for bad in ("", "0", "-5", "-100123", "1e3", "abc", "12 3", "9" * 16, "+7"):
        assert parse_positive_id(bad) is None


# --- outbound ----------------------------------------------------------------------------------


async def test_dry_run_records_and_never_uses_the_network() -> None:
    tg = client()
    await tg.send("INC-AB Pool full. AB-1:Reset AB-2:Failover")
    assert [m.text for m in tg.outbox] == ["INC-AB Pool full. AB-1:Reset AB-2:Failover"]
    assert TOKEN not in str(tg.outbox)


async def test_pager_invariants_still_apply() -> None:
    tg = client()
    with pytest.raises(PagerInvariantError):
        await tg.send("hello without a prefix")
    with pytest.raises(PagerInvariantError):
        await tg.send("INC-AB " + "x " * 100)


async def test_live_send_posts_to_the_allowed_chat() -> None:
    seen: list[httpx.Request] = []

    def handle(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json={"ok": True, "result": {}})

    tg = TelegramClient(cfg(), dry_run=False, transport=httpx.MockTransport(handle))
    await tg.send("INC-AB RESOLVED")
    await tg.aclose()
    assert seen[0].url.path == f"/bot{TOKEN}/sendMessage"
    assert json.loads(seen[0].content) == {"chat_id": CHAT, "text": "INC-AB RESOLVED"}


@pytest.mark.parametrize(
    ("status", "retryable"), [(500, True), (429, True), (408, True), (401, False), (400, False)]
)
async def test_http_errors_map_to_sms_send_error_without_the_token(status: int, retryable: bool) -> None:
    tg = TelegramClient(cfg(), dry_run=False, transport=httpx.MockTransport(lambda r: httpx.Response(status)))
    with pytest.raises(SmsSendError) as err:
        await tg.send("INC-AB RESOLVED")
    assert err.value.retryable is retryable and TOKEN not in str(err.value)


async def test_transport_failure_and_not_ok_body_do_not_leak_the_token() -> None:
    def boom(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("cannot reach " + str(req.url))

    tg = TelegramClient(cfg(), dry_run=False, transport=httpx.MockTransport(boom))
    with pytest.raises(SmsSendError) as err:
        await tg.send("INC-AB RESOLVED")
    assert TOKEN not in str(err.value) and err.value.__cause__ is None and err.value.__suppress_context__
    bad = TelegramClient(
        cfg(), dry_run=False, transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"ok": False}))
    )
    with pytest.raises(SmsSendError) as err2:
        await bad.send("INC-AB RESOLVED")
    assert err2.value.retryable is False


# --- configuration -----------------------------------------------------------------------------


def test_live_client_needs_a_complete_valid_config() -> None:
    with pytest.raises(TelegramConfigError, match="TELEGRAM_ALLOWED_USER_ID"):
        TelegramClient(cfg(allowed_user_id=""), dry_run=False)
    with pytest.raises(TelegramConfigError, match="TELEGRAM_ALLOWED_CHAT_ID"):
        TelegramClient(cfg(allowed_chat_id="-100123"), dry_run=False)  # a group id


def test_settings_from_env() -> None:
    s = TelegramSettings.from_env(
        {
            "TELEGRAM_BOT_TOKEN": f" {TOKEN} ",
            "TELEGRAM_ALLOWED_CHAT_ID": "5",
            "TELEGRAM_ALLOWED_USER_ID": "6",
            "TELEGRAM_WEBHOOK_SECRET": SECRET,
        }
    )
    assert s.enabled and (s.chat_id, s.user_id) == (5, 6) and s.missing() == [] and s.invalid() == []
    assert TOKEN not in repr(s) and SECRET not in repr(s)
    assert not TelegramSettings.from_env({}).enabled


def live(**kw: Any) -> Settings:
    base: dict[str, Any] = {
        "dry_run": False,
        "alert_webhook_secret": "a",
        "api_read_secret": SecretStr("r"),
        "telegram": cfg(),
    }
    return Settings(**{**base, **kw})


def test_live_telegram_needs_no_africastalking_settings() -> None:
    live().validate_for_runtime()
    assert live().channel == "telegram" and "sms_channel=telegram" in live().startup_line()
    assert "***" in live().startup_line() and str(USER) not in live().startup_line()


def test_live_telegram_reports_missing_and_invalid_names_only() -> None:
    with pytest.raises(ConfigError) as err:
        live(telegram=cfg(allowed_user_id="", webhook_secret=SecretStr(""))).validate_for_runtime()
    text = str(err.value)
    assert "TELEGRAM_ALLOWED_USER_ID" in text and "TELEGRAM_WEBHOOK_SECRET" in text and TOKEN not in text
    with pytest.raises(ConfigError, match="positive integer"):
        live(telegram=cfg(allowed_chat_id="-100999")).validate_for_runtime()


def test_both_live_channels_are_refused() -> None:
    both = live(africastalking=_at_settings(username="u", api_key=SecretStr("k")))
    with pytest.raises(ConfigError, match="one live channel"):
        both.validate_for_runtime()


# --- webhook route -----------------------------------------------------------------------------


@pytest.fixture()
def rig() -> Any:
    settings_ = Settings(use_in_memory=True, africastalking=_at_settings(), frontend_dir=None)
    base = build_in_memory_services(settings_)
    services = dataclasses.replace(base, telegram=client(), telegram_webhook_secret=SECRET, channel="telegram")
    with TestClient(create_app(services, settings_)) as c:
        yield c, services


def _page(c: TestClient) -> tuple[str, str]:
    incident = str(c.post("/webhooks/alerts", json=ALERT).json()["incident_id"])
    page = c.get("/api/demo/outbox").json()[-1]["text"]
    match = re.match(r"INC-([A-Z0-9]{2})", page)
    assert match is not None
    return incident, match.group(1)


def _post(c: TestClient, update: object, secret: str | None = SECRET) -> httpx.Response:
    headers = {"X-Telegram-Bot-Api-Secret-Token": secret} if secret is not None else {}
    return c.post("/webhooks/telegram", content=json.dumps(update), headers=headers)


def _state(c: TestClient, incident: str) -> str:
    return str({r["incident_id"]: r["state"] for r in c.get("/api/incidents").json()}[incident])


def test_webhook_is_404_without_the_telegram_channel() -> None:
    settings_ = Settings(use_in_memory=True, africastalking=_at_settings(), frontend_dir=None)
    with TestClient(create_app(build_in_memory_services(settings_), settings_)) as c:
        assert c.post("/webhooks/telegram", json={}).status_code == 404


@pytest.mark.parametrize("secret", [None, "", "wrong"])
def test_webhook_needs_the_secret_header(rig: Any, secret: str | None) -> None:
    c, _ = rig
    incident, token = _page(c)
    assert _post(c, msg(text=f"{token}-1"), secret).status_code == 403
    assert _state(c, incident) == "AWAITING_APPROVAL"


def test_allowed_user_reply_resolves_and_redelivery_is_idempotent(rig: Any) -> None:
    c, services = rig
    incident, token = _page(c)
    assert _post(c, msg(text=f"{token}-1", update_id=11)).json() == {"status": "ok"}
    assert _state(c, incident) == "RESOLVED"
    sent = len(services.sms.outbox)
    assert _post(c, msg(text=f"{token}-1", update_id=11)).json() == {}  # same update id: nothing happens
    assert len(services.sms.outbox) == sent


def test_group_chat_messages_do_nothing_and_leave_no_audit_trace(rig: Any) -> None:
    c, services = rig
    incident, token = _page(c)
    before = len(asyncio.run(services.audit.records(UUID0)))
    assert _post(c, msg(text=f"{token}-1", chat_type="supergroup", chat_id=-100555)).json() == {}
    assert _state(c, incident) == "AWAITING_APPROVAL"
    assert len(asyncio.run(services.audit.records(UUID0))) == before


def test_other_private_senders_are_rejected_and_audited_with_a_masked_id(rig: Any) -> None:
    c, services = rig
    incident, token = _page(c)
    assert _post(c, msg(text=f"{token}-1", user_id=777000111, chat_id=777000111)).status_code == 200
    assert _state(c, incident) == "AWAITING_APPROVAL"
    events = asyncio.run(services.audit.records(UUID0))
    last = events[-1]
    assert last.event_type == "SECURITY_VIOLATION" and last.payload["sender"] == "***111"
    assert "777000111" not in json.dumps(last.payload)


def test_malformed_body_is_a_400(rig: Any) -> None:
    c, _ = rig
    resp = c.post("/webhooks/telegram", content=b"{not json", headers={"X-Telegram-Bot-Api-Secret-Token": SECRET})
    assert resp.status_code == 400


UUID0 = __import__("uuid").UUID(int=0)  # the system incident that holds security events
