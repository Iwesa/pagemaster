"""scripts/telegram_setup.py: prints chat_id and user_id for the first private message."""
from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[2]
TOKEN = "123456:SECRET-bot-token"


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("telegram_setup", ROOT / "scripts" / "telegram_setup.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def private(update_id: int, chat: int, user: int, name: str = "ada") -> dict[str, Any]:
    return {
        "update_id": update_id,
        "message": {"chat": {"id": chat, "type": "private"}, "from": {"id": user, "is_bot": False, "username": name}, "text": "hi"},
    }


def group(update_id: int) -> dict[str, Any]:
    return {
        "update_id": update_id,
        "message": {"chat": {"id": -100777, "type": "supergroup"}, "from": {"id": 5, "is_bot": False}, "text": "hi"},
    }


class Bot:
    """A fake Bot API: ``batches`` are returned by successive getUpdates calls."""

    def __init__(self, batches: list[list[dict[str, Any]]], *, webhook_url: str = "") -> None:
        self.batches = batches
        self.webhook_url = webhook_url
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        assert request.url.path.startswith(f"/bot{TOKEN}/")
        body: dict[str, Any] = json.loads(request.content) if request.content else {}
        self.calls.append((method, body))
        if method == "getMe":
            return httpx.Response(200, json={"ok": True, "result": {"username": "pagemaster_bot"}})
        if method == "getWebhookInfo":
            return httpx.Response(200, json={"ok": True, "result": {"url": self.webhook_url}})
        if method == "deleteWebhook":
            self.webhook_url = ""
            return httpx.Response(200, json={"ok": True, "result": True})
        if method == "setWebhook":
            self.webhook_url = body["url"]
            return httpx.Response(200, json={"ok": True, "result": True})
        if method == "getUpdates":
            batch = self.batches.pop(0) if self.batches else []
            return httpx.Response(200, json={"ok": True, "result": batch})
        return httpx.Response(404, json={"ok": False, "description": "unknown method"})

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))


def run(bot: Bot, *argv: str, env: dict[str, str] | None = None) -> tuple[int, str]:
    out = io.StringIO()
    environ = {"TELEGRAM_BOT_TOKEN": TOKEN} if env is None else env
    code = load().main(list(argv), environ, out, bot.client())
    return code, out.getvalue()


def test_prints_chat_id_and_user_id_for_the_first_private_message() -> None:
    bot = Bot([[group(1), private(2, 424242, 424242, "ada")]])
    code, text = run(bot, "--timeout", "30")
    assert code == 0
    assert "chat_id=424242" in text and "user_id=424242" in text
    assert "TELEGRAM_ALLOWED_CHAT_ID=424242" in text and "TELEGRAM_ALLOWED_USER_ID=424242" in text
    assert "@pagemaster_bot" in text and "ignored 1" in text
    assert TOKEN not in text


def test_group_messages_alone_never_produce_ids() -> None:
    times = iter(range(0, 1000, 20))
    mod = load()
    bot = Bot([[group(1)], [group(2)], [group(3)]])
    out = io.StringIO()
    code = mod.discover(bot.client(), TOKEN, timeout=50, out=out, now=lambda: float(next(times)))
    assert code == 1
    assert "chat_id=" not in out.getvalue() and "Timed out" in out.getvalue()


def test_updates_are_acknowledged_with_an_offset() -> None:
    bot = Bot([[private(41, 9, 9)]])
    code, _ = run(bot, "--timeout", "30")
    assert code == 0
    updates = [body for method, body in bot.calls if method == "getUpdates"]
    assert updates[-1]["offset"] == 42


def test_refuses_to_run_without_a_token() -> None:
    code, text = run(Bot([]), env={})
    assert code == 2 and "TELEGRAM_BOT_TOKEN" in text


def test_registered_webhook_blocks_discovery_unless_dropped() -> None:
    bot = Bot([[private(1, 3, 4)]], webhook_url="https://x.example/webhooks/telegram")
    code, text = run(bot, "--timeout", "30")
    assert code == 2 and "--drop-webhook" in text and not any(m == "getUpdates" for m, _ in bot.calls)
    code, text = run(bot, "--timeout", "30", "--drop-webhook")
    assert code == 0 and "chat_id=3" in text and "user_id=4" in text


def test_telegram_errors_exit_1_without_the_token() -> None:
    def deny(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"ok": False, "description": "Unauthorized"})

    out = io.StringIO()
    code = load().main([], {"TELEGRAM_BOT_TOKEN": TOKEN}, out, httpx.Client(transport=httpx.MockTransport(deny)))
    assert code == 1 and "Unauthorized" in out.getvalue() and TOKEN not in out.getvalue()


def test_set_webhook_registers_url_and_secret() -> None:
    bot = Bot([])
    env = {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_WEBHOOK_SECRET": "abc_DEF-123"}
    code, text = run(bot, "--set-webhook", "https://demo.example/webhooks/telegram", env=env)
    assert code == 0 and "https://demo.example/webhooks/telegram" in text
    call = next(body for method, body in bot.calls if method == "setWebhook")
    assert call["secret_token"] == "abc_DEF-123" and call["allowed_updates"] == ["message"]
    assert "abc_DEF-123" not in text


def test_set_webhook_validates_input() -> None:
    env = {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_WEBHOOK_SECRET": "ok_secret"}
    assert run(Bot([]), "--set-webhook", "http://plain.example/x", env=env)[0] == 1
    bad = {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_WEBHOOK_SECRET": "has space!"}
    code, text = run(Bot([]), "--set-webhook", "https://ok.example/x", env=bad)
    assert code == 1 and "TELEGRAM_WEBHOOK_SECRET" in text


def test_script_is_standalone_and_never_takes_the_token_as_an_argument() -> None:
    source = (ROOT / "scripts" / "telegram_setup.py").read_text(encoding="utf-8")
    assert "backend" not in source.replace("backend/requirements.txt", "")
    assert "--token" not in source
