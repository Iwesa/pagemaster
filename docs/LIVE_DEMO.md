# Live demo over Telegram

This runs Pagemaster for real on one machine: an alert arrives, the page lands in **your private Telegram chat** with a bot, you reply `<TOKEN>-1` or `<TOKEN>-2`, and the confirmation comes back in the same chat. Remediation is still simulated; only the messaging is live.

> Do not use `DEMO_MODE` here. `DEMO_MODE=true` refuses to start while a bot token is set, on purpose, so a public demo can never send real messages. For the public, no-credentials demo see `docs/DEPLOY.md`.
>
> Status: the Telegram client, the webhook route and `scripts/telegram_setup.py` are covered by tests that use a fake Bot API. They have not been run against the real Telegram servers by the author.

## What is restricted

Pagemaster accepts a reply only when all of these hold:

- the request carries the right `X-Telegram-Bot-Api-Secret-Token` (`TELEGRAM_WEBHOOK_SECRET`); a missing or wrong header gets `403`;
- the message is in a **private chat**; group, supergroup and channel messages are ignored without a trace;
- `chat.id` equals `TELEGRAM_ALLOWED_CHAT_ID` **and** `from.id` equals `TELEGRAM_ALLOWED_USER_ID` (both, not either); the sender is not a bot;
- the text is at most 256 characters and is a valid reply (`<TOKEN>-1` or `<TOKEN>-2`).

Anyone else who writes to the bot in a private chat is dropped and audited as a security event with a masked id (`***123`). Each Telegram `update_id` is processed once, so redelivery does nothing. Pages are sent only to the allowed chat, with the same pager rules as SMS (ASCII, at most 160 GSM-7 septets, `INC-<TOKEN>` prefix).

## Steps

### 1. Create the bot

In Telegram, talk to [@BotFather](https://t.me/BotFather): `/newbot`, pick a name and a username, and copy the token (`123456:ABC...`). Treat it like a password. If it leaks, send `/revoke` to BotFather.

### 2. Find your chat_id and user_id

```
export TELEGRAM_BOT_TOKEN=123456:ABC...        # PowerShell: $env:TELEGRAM_BOT_TOKEN = "..."
python scripts/telegram_setup.py
```

The script prints the bot's name and waits (up to 2 minutes, `--timeout N` to change it). Open a **private** chat with your bot and send any message. It then prints:

```
chat_id=123456789
user_id=123456789

Add to your environment (.env):
TELEGRAM_ALLOWED_CHAT_ID=123456789
TELEGRAM_ALLOWED_USER_ID=123456789
```

For a private chat the two numbers are normally equal. The script skips messages from groups and from bots, and it never prints the token. The token is read from the environment only; there is no `--token` option on purpose, so it stays out of your shell history.

If the script says a webhook is registered, `getUpdates` is blocked by Telegram. Re-run with `--drop-webhook` (you register the webhook again in step 5).

### 3. Configure `.env`

```
DRY_RUN=false
DEMO_MODE=false

TELEGRAM_BOT_TOKEN=123456:ABC...
TELEGRAM_ALLOWED_CHAT_ID=123456789
TELEGRAM_ALLOWED_USER_ID=123456789
TELEGRAM_WEBHOOK_SECRET=<1-256 chars of A-Z a-z 0-9 _ ->     # openssl rand -hex 24

ALERT_WEBHOOK_SECRET=<random>        # required in live mode
API_READ_SECRET=<random>             # required in live mode

# One live channel only: blank these.
AFRICASTALKING_USERNAME=
AFRICASTALKING_API_KEY=
AFRICASTALKING_WEBHOOK_SECRET=
ONCALL_PHONE_NUMBER=

POSTGRES_PASSWORD=<random>
MCP_READER_PASSWORD=<random>
REDIS_PASSWORD=<random>
```

The app refuses to start with a clear message (variable names only) if something is missing, if an id is not a positive integer (a negative id is a group), or if both channels are configured.

### 4. Start the stack and expose it over HTTPS

```
docker compose up -d --build --wait
```

Telegram only calls HTTPS URLs, on port 443, 80, 88 or 8443. Use a VM with Caddy as in `docs/DEPLOY.md` (section 5), or for a laptop demo a tunnel such as `cloudflared tunnel --url http://localhost:8000`.

### 5. Register the webhook

```
export TELEGRAM_BOT_TOKEN=123456:ABC...
export TELEGRAM_WEBHOOK_SECRET=<the same secret as in .env>
python scripts/telegram_setup.py --set-webhook https://YOUR-HOST/webhooks/telegram
```

It prints `Webhook registered: https://YOUR-HOST/webhooks/telegram`. Only `message` updates are requested.

### 6. Give the database runbooks (throwaway demo databases only)

A live (`DRY_RUN=false`) database holds no demo data, so there are no approved runbooks and every page would end with "No approved action". For a demo database that holds nothing real, load the demo seed once:

```
docker compose exec -T postgres psql -U pagemaster -d pagemaster < database/30_demo_seed.sql
```

In PowerShell (no `<` redirection): `Get-Content database/30_demo_seed.sql | docker compose exec -T postgres psql -U pagemaster -d pagemaster`.

Never do this to a database that holds real incidents or runbooks; the seed is demo data. Its log lines are timestamped relative to the moment you load it, so after about 15 minutes the pages show `[DEGRADED]` (no recent logs), but the runbooks are still offered. Loading the seed again does not refresh the logs (existing rows are skipped); recreate the volume (`docker compose down -v`) for a fresh window.

### 7. Fire an alert and reply

```
curl -s -X POST https://YOUR-HOST/webhooks/alerts \
  -H "Authorization: Bearer $ALERT_WEBHOOK_SECRET" \
  -H 'Content-Type: application/json' \
  -d '{"service_name":"auth-db","error_code":"DB_POOL_EXHAUSTED","summary":"pool at 100%"}'
```

The bot sends a page of at most 160 characters. Its shape is:

```
INC-7K auth-db: <root cause from telemetry>. 7K-1:Reset connecti 7K-2:Failover to rep
```

(the summary and the two runbook titles are shortened to fit).

Reply `7K-1`. Within a few seconds you get `INC-7K RESOLVED`. Other things to show:

- `rogue-gateway` / `ROGUE_TARGET`: approve either option and you get `INC-XX BLOCKED: unsafe target. No action taken.` (the runbook targets another host, so the Tripwire refuses).
- `inject-gateway` / `INJECT_ATTEMPT`: the telemetry contains an injection line; the page shows `***` in its place and nothing approves itself.
- Reply from a group, or from a second Telegram account: nothing happens. The second account is recorded as a `SECURITY_VIOLATION` event (masked id) on the system incident in the `audit_trail` table; it is not readable through the API.

Read the audit chain of an incident (needs the read key):

```
curl -s -H "Authorization: Bearer $API_READ_SECRET" https://YOUR-HOST/api/incidents/<incident_id>/audit
```

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| Backend exits at start with `invalid configuration; missing: ...` | A `TELEGRAM_*`, `ALERT_WEBHOOK_SECRET` or `API_READ_SECRET` value is empty. |
| `configure one live channel` | `AFRICASTALKING_*` values are still set. Blank them. |
| `DEMO_MODE=true refuses live messaging credentials` | You set `DEMO_MODE=true` next to a bot token. Use `DEMO_MODE=false`. |
| The alert is accepted but no message arrives | Check `docker compose logs backend` for `sms send failed`; check that you sent the bot a message first (bots cannot start a chat); check the ids with the setup script. |
| You reply and nothing happens | Run `curl https://api.telegram.org/bot$TELEGRAM_BOT_TOKEN/getWebhookInfo` and look at `last_error_message`. A `403` from the webhook means the secret differs from `TELEGRAM_WEBHOOK_SECRET`. A group chat is always ignored. |
| `POST /webhooks/telegram` returns `404` | The backend is not on the Telegram channel (no `TELEGRAM_BOT_TOKEN`). |
| `setup` script: "A webhook is registered" | Telegram blocks `getUpdates` while a webhook exists. Use `--drop-webhook`, then register again. |

To go back to a public demo: stop the stack, blank `TELEGRAM_BOT_TOKEN`, set `DRY_RUN=true` and `DEMO_MODE=true`, and follow `docs/DEPLOY.md`. Revoke the bot token with BotFather if the machine was shared.
