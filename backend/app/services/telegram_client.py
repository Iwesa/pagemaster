"""Telegram channel adapter implementing ``SmsPort`` (outbound) plus inbound update filtering.

Outbound: ``send`` posts the pager text to the one allowed private chat through the Bot API.
With ``dry_run`` nothing touches the network and messages go to a bounded in-memory outbox.

Inbound: ``classify_update`` accepts a reply only when ALL of these hold:

* the update is a plain ``message`` (edited messages, channel posts and callbacks are ignored);
* the chat is a *private* chat. Group, supergroup and channel chats are ignored without a trace;
* ``chat.id`` equals ``TELEGRAM_ALLOWED_CHAT_ID`` and ``from.id`` equals ``TELEGRAM_ALLOWED_USER_ID``
  (both are required; neither alone is enough);
* the sender is not a bot and the text is short.

The bot token is a ``SecretStr``. It is never logged and never placed in an exception message
(the Bot API puts it in the URL, so only exception *types* are reported).
"""
from __future__ import annotations

import logging
import os
import re
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal

import httpx
from pydantic import BaseModel, ConfigDict, SecretStr

from backend.app.services.africastalking_client import SmsSendError
from backend.app.services.sms_common import OUTBOX_MAX_MESSAGES, OutboxMessage, validate_outbound

logger = logging.getLogger(__name__)

__all__ = [
    "TELEGRAM_API_BASE",
    "InboundVerdict",
    "TelegramClient",
    "TelegramConfigError",
    "TelegramSettings",
    "mask_id",
    "parse_positive_id",
]

TELEGRAM_API_BASE: Final[str] = "https://api.telegram.org"
MAX_REPLY_CHARS: Final[int] = 256
_HTTP_TIMEOUT_SECONDS: Final[float] = 10.0
_ID_RE: Final[re.Pattern[str]] = re.compile(r"[1-9][0-9]{0,14}", re.ASCII)


class TelegramConfigError(RuntimeError):
    """Live Telegram was requested without valid settings."""


def parse_positive_id(raw: str) -> int | None:
    """A Telegram user or private chat id: a positive integer. Negative ids are groups and channels."""
    text = raw.strip()
    return int(text) if _ID_RE.fullmatch(text) else None


def mask_id(value: int) -> str:
    """``123456789`` -> ``***789`` for logs and audit payloads."""
    return f"***{str(value)[-3:]}"


class TelegramSettings(BaseModel):
    """Telegram configuration (``TELEGRAM_*`` variables). Empty token means the channel is off."""

    model_config = ConfigDict(frozen=True)

    bot_token: SecretStr = SecretStr("")
    allowed_chat_id: str = ""
    allowed_user_id: str = ""
    webhook_secret: SecretStr = SecretStr("")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> TelegramSettings:
        source = os.environ if env is None else env
        return cls(
            bot_token=SecretStr(source.get("TELEGRAM_BOT_TOKEN", "").strip()),
            allowed_chat_id=source.get("TELEGRAM_ALLOWED_CHAT_ID", "").strip(),
            allowed_user_id=source.get("TELEGRAM_ALLOWED_USER_ID", "").strip(),
            webhook_secret=SecretStr(source.get("TELEGRAM_WEBHOOK_SECRET", "").strip()),
        )

    @property
    def enabled(self) -> bool:
        return bool(self.bot_token.get_secret_value())

    @property
    def any_set(self) -> bool:
        return bool(
            self.enabled
            or self.allowed_chat_id
            or self.allowed_user_id
            or self.webhook_secret.get_secret_value()
        )

    @property
    def chat_id(self) -> int | None:
        return parse_positive_id(self.allowed_chat_id)

    @property
    def user_id(self) -> int | None:
        return parse_positive_id(self.allowed_user_id)

    def missing(self) -> list[str]:
        """Names of required variables that are empty."""
        return [
            name
            for name, value in (
                ("TELEGRAM_BOT_TOKEN", self.bot_token.get_secret_value()),
                ("TELEGRAM_ALLOWED_CHAT_ID", self.allowed_chat_id),
                ("TELEGRAM_ALLOWED_USER_ID", self.allowed_user_id),
                ("TELEGRAM_WEBHOOK_SECRET", self.webhook_secret.get_secret_value()),
            )
            if not value
        ]

    def invalid(self) -> list[str]:
        """Names of ids that are set but are not positive integers (private chat / user ids)."""
        bad: list[str] = []
        if self.allowed_chat_id and self.chat_id is None:
            bad.append("TELEGRAM_ALLOWED_CHAT_ID")
        if self.allowed_user_id and self.user_id is None:
            bad.append("TELEGRAM_ALLOWED_USER_ID")
        return bad


@dataclass(frozen=True, slots=True)
class InboundVerdict:
    """What to do with one Telegram update."""

    #: ``accept``: authorized reply. ``ignore``: group/channel/other chatter, no trace.
    #: ``reject``: a private message from someone else (audited by the route).
    kind: Literal["accept", "ignore", "reject"]
    text: str = ""
    update_id: int | None = None
    #: Masked sender id for audit payloads (``reject`` only).
    sender: str = ""


def _int_field(obj: object, key: str) -> int | None:
    if not isinstance(obj, dict):
        return None
    value = obj.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class TelegramClient:
    """``SmsPort`` over the Telegram Bot API, locked to one private chat and one user."""

    def __init__(
        self,
        settings: TelegramSettings,
        *,
        dry_run: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._dry_run = dry_run
        self._outbox: deque[OutboxMessage] = deque(maxlen=OUTBOX_MAX_MESSAGES)
        self._http: httpx.AsyncClient | None = None
        if not dry_run:
            problems = settings.missing() + settings.invalid()
            if problems:
                raise TelegramConfigError(f"live Telegram requires valid: {', '.join(problems)}")
            self._http = httpx.AsyncClient(transport=transport, timeout=_HTTP_TIMEOUT_SECONDS)

    @property
    def dry_run(self) -> bool:
        return self._dry_run

    @property
    def outbox(self) -> tuple[OutboxMessage, ...]:
        return tuple(self._outbox)

    # -- outbound ---------------------------------------------------------------------------
    async def send(self, text: str) -> None:
        safe = validate_outbound(text)  # same pager invariant as every other channel
        chat_id = self._settings.chat_id
        if self._http is None:
            self._outbox.append(OutboxMessage(text=safe, to=f"tg:{mask_id(chat_id or 0)}"))
            logger.info("DRY_RUN telegram message recorded (%d chars)", len(safe))
            return
        assert chat_id is not None  # checked at construction
        url = f"{TELEGRAM_API_BASE}/bot{self._settings.bot_token.get_secret_value()}/sendMessage"
        try:
            response = await self._http.post(url, json={"chat_id": chat_id, "text": safe})
        except httpx.HTTPError as exc:  # the URL holds the token: report the type only
            raise SmsSendError(f"telegram request failed: {type(exc).__name__}") from None
        if not response.is_success:
            status = response.status_code
            raise SmsSendError(
                f"telegram returned HTTP {status}",
                retryable=status >= 500 or status in (408, 429),
            )
        try:
            body: Any = response.json()
            ok = isinstance(body, dict) and body.get("ok") is True
        except ValueError:
            ok = False
        if not ok:
            raise SmsSendError("telegram response was not ok", retryable=False)

    # -- inbound ----------------------------------------------------------------------------
    def classify_update(self, update: object) -> InboundVerdict:
        """Decide what to do with a Bot API ``Update``. Never raises on malformed input."""
        update_id = _int_field(update, "update_id")
        message = update.get("message") if isinstance(update, dict) else None
        if not isinstance(message, dict):
            return InboundVerdict("ignore", update_id=update_id)  # edits, channel posts, callbacks
        chat = message.get("chat")
        if not isinstance(chat, dict) or chat.get("type") != "private":
            return InboundVerdict("ignore", update_id=update_id)  # groups, supergroups, channels
        sender = message.get("from")
        sender_id = _int_field(sender, "id")
        chat_id = _int_field(chat, "id")
        is_bot = isinstance(sender, dict) and sender.get("is_bot") is True
        allowed_chat = self._settings.chat_id
        allowed_user = self._settings.user_id
        if (
            is_bot
            or sender_id is None
            or chat_id is None
            or allowed_chat is None
            or allowed_user is None
            or chat_id != allowed_chat
            or sender_id != allowed_user
        ):
            return InboundVerdict(
                "reject", update_id=update_id, sender=mask_id(sender_id) if sender_id is not None else "?"
            )
        text = message.get("text")
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_REPLY_CHARS:
            return InboundVerdict("ignore", update_id=update_id)
        return InboundVerdict("accept", text=text, update_id=update_id)

    async def aclose(self) -> None:
        if self._http is not None:
            await self._http.aclose()
