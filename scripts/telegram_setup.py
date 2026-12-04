#!/usr/bin/env python3
"""Find your Telegram chat_id and user_id (and optionally register the webhook).

Usage (the token is read from the environment, never from the command line):

    TELEGRAM_BOT_TOKEN=123456:ABC... python scripts/telegram_setup.py
    # ... now open Telegram and send any message to your bot (a private chat, not a group)

    TELEGRAM_BOT_TOKEN=... TELEGRAM_WEBHOOK_SECRET=... \\
        python scripts/telegram_setup.py --set-webhook https://your-host.example/webhooks/telegram

Discovery mode waits for the first *private* message sent to the bot and prints::

    chat_id=123456789
    user_id=123456789

plus ready-to-paste ``TELEGRAM_ALLOWED_CHAT_ID=`` / ``TELEGRAM_ALLOWED_USER_ID=`` lines. Messages
from groups, supergroups and channels are skipped (Pagemaster ignores them too). Discovery uses
``getUpdates``, which Telegram refuses while a webhook is registered; pass ``--drop-webhook`` to
remove it first.

Exit codes: 0 success, 1 nothing found before the timeout or a Telegram error, 2 bad usage/config.
Only the Python standard library and ``httpx`` (already in backend/requirements.txt) are used.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import time
from collections.abc import Mapping, Sequence
from typing import Any, TextIO

import httpx

API_BASE = "https://api.telegram.org"
SECRET_RE = re.compile(r"[A-Za-z0-9_-]{1,256}")
POLL_SECONDS = 25  # Telegram long-poll length per request


class SetupError(Exception):
    """A user-facing failure (message never contains the token)."""


def _call(client: httpx.Client, token: str, method: str, payload: Mapping[str, Any] | None = None) -> Any:
    """POST one Bot API method and return its ``result``. Errors never include the URL (token)."""
    try:
        response = client.post(f"{API_BASE}/bot{token}/{method}", json=dict(payload or {}))
    except httpx.HTTPError as exc:
        raise SetupError(f"{method}: request failed ({type(exc).__name__})") from None
    try:
        body = response.json()
    except ValueError:
        raise SetupError(f"{method}: HTTP {response.status_code}, not JSON") from None
    if not isinstance(body, dict) or body.get("ok") is not True:
        description = body.get("description", "unknown error") if isinstance(body, dict) else "unknown error"
        raise SetupError(f"{method}: {description} (HTTP {response.status_code})")
    return body.get("result")


def private_senders(updates: Sequence[object]) -> tuple[list[tuple[int, int, str]], int]:
    """``([(chat_id, user_id, label)], ignored)`` for the private messages in ``updates``."""
    found: list[tuple[int, int, str]] = []
    ignored = 0
    for update in updates:
        message = update.get("message") if isinstance(update, dict) else None
        chat = message.get("chat") if isinstance(message, dict) else None
        sender = message.get("from") if isinstance(message, dict) else None
        if (
            not isinstance(chat, dict)
            or chat.get("type") != "private"
            or not isinstance(sender, dict)
            or sender.get("is_bot") is True
            or not isinstance(chat.get("id"), int)
            or not isinstance(sender.get("id"), int)
        ):
            ignored += 1
            continue
        label = str(sender.get("username") or sender.get("first_name") or "")
        found.append((chat["id"], sender["id"], label))
    return found, ignored


def discover(
    client: httpx.Client,
    token: str,
    *,
    timeout: float,
    out: TextIO,
    now: Any = time.monotonic,
) -> int:
    """Wait for a private message and print the ids. Returns the exit code."""
    me = _call(client, token, "getMe")
    handle = me.get("username", "?") if isinstance(me, dict) else "?"
    print(f"Bot: @{handle}", file=out)
    print("Send any message to this bot from your own Telegram account (private chat). Waiting...", file=out)
    deadline = now() + timeout
    offset: int | None = None
    skipped = 0
    while now() < deadline:
        wait = max(0, min(POLL_SECONDS, int(deadline - now())))
        payload: dict[str, Any] = {"timeout": wait, "allowed_updates": ["message"]}
        if offset is not None:
            payload["offset"] = offset
        updates = _call(client, token, "getUpdates", payload)
        if not isinstance(updates, list):
            raise SetupError("getUpdates: unexpected response")
        ids = [u["update_id"] for u in updates if isinstance(u, dict) and isinstance(u.get("update_id"), int)]
        if ids:
            offset = max(ids) + 1
        found, ignored = private_senders(updates)
        skipped += ignored
        if found:
            chat_id, user_id, label = found[0]
            _call(client, token, "getUpdates", {"offset": offset, "timeout": 0})  # acknowledge
            print(f"chat_id={chat_id}", file=out)
            print(f"user_id={user_id}", file=out)
            if label:
                print(f"(sender: {label})", file=out)
            print("", file=out)
            print("Add to your environment (.env):", file=out)
            print(f"TELEGRAM_ALLOWED_CHAT_ID={chat_id}", file=out)
            print(f"TELEGRAM_ALLOWED_USER_ID={user_id}", file=out)
            if skipped:
                print(f"(ignored {skipped} non-private or bot update(s))", file=out)
            return 0
    print("Timed out: no private message arrived. Message the bot and run this again.", file=out)
    if skipped:
        print(f"(ignored {skipped} non-private or bot update(s); group chats are not supported)", file=out)
    return 1


def set_webhook(client: httpx.Client, token: str, url: str, secret: str, *, out: TextIO) -> int:
    if not url.startswith("https://"):
        raise SetupError("--set-webhook needs an https:// URL (Telegram requires TLS)")
    if SECRET_RE.fullmatch(secret) is None:
        raise SetupError("TELEGRAM_WEBHOOK_SECRET must be 1-256 characters of A-Z a-z 0-9 _ -")
    _call(
        client,
        token,
        "setWebhook",
        {"url": url, "secret_token": secret, "allowed_updates": ["message"], "drop_pending_updates": True},
    )
    info = _call(client, token, "getWebhookInfo")
    registered = info.get("url", "") if isinstance(info, dict) else ""
    print(f"Webhook registered: {registered}", file=out)
    return 0


def main(
    argv: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
    out: TextIO | None = None,
    client: httpx.Client | None = None,
) -> int:
    stream = out if out is not None else sys.stdout
    source = os.environ if env is None else env
    parser = argparse.ArgumentParser(description="Find your Telegram chat_id and user_id.")
    parser.add_argument("--timeout", type=float, default=120.0, help="seconds to wait for a message (default 120)")
    parser.add_argument("--drop-webhook", action="store_true", help="delete a registered webhook first")
    parser.add_argument("--set-webhook", metavar="URL", help="register URL as the bot's webhook and exit")
    args = parser.parse_args(argv)
    token = source.get("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        print("TELEGRAM_BOT_TOKEN is not set. Create a bot with @BotFather and export the token.", file=stream)
        return 2
    http = client if client is not None else httpx.Client(timeout=POLL_SECONDS + 10)
    try:
        if args.set_webhook:
            return set_webhook(http, token, args.set_webhook, source.get("TELEGRAM_WEBHOOK_SECRET", "").strip(), out=stream)
        info = _call(http, token, "getWebhookInfo")
        if isinstance(info, dict) and info.get("url"):
            if not args.drop_webhook:
                print(
                    "A webhook is registered, so getUpdates is blocked. Re-run with --drop-webhook "
                    "(you can register it again with --set-webhook afterwards).",
                    file=stream,
                )
                return 2
            _call(http, token, "deleteWebhook", {"drop_pending_updates": False})
            print("Webhook removed.", file=stream)
        return discover(http, token, timeout=args.timeout, out=stream)
    except SetupError as exc:
        print(f"error: {exc}", file=stream)
        return 1
    finally:
        if client is None:
            http.close()


if __name__ == "__main__":
    raise SystemExit(main())
