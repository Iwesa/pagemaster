# Deploying the demo stack to a free or low-cost Docker host

This guide puts the full `docker-compose.yml` stack (Postgres 16, Redis 7 and the backend with the pager UI) on one small virtual machine and serves it over HTTPS as a **public demo**: `DRY_RUN=true`, `DEMO_MODE=true`, no real SMS or Telegram messages, remediation simulated.

> Status: the compose file and the in-memory paths are tested, but this guide has not been run on a hosting provider by its author, and the Docker image has not been exercised end to end (see the README status section). Treat the first deployment as a dry run of the guide itself, and report what breaks.
>
> A real on-call deployment (live Africa's Talking or Telegram) is a different setup. See `docs/LIVE_DEMO.md`. Never combine it with `DEMO_MODE`.

## 1. Pick a host

The stack needs a machine that runs `docker compose`. Platforms that run a single container image (most "deploy a Dockerfile" services) do not fit, because the stack is three services with a persistent volume.

| Host type | Notes |
| --- | --- |
| Always-free VM tier of a large cloud (for example Oracle Cloud "Always Free" Ampere A1 or AMD micro shapes) | Free, but capacity and terms change, signups can be refused, and idle instances may be reclaimed. The Ampere shapes are ARM: the base images are multi-arch, but build once and watch for wheel errors. |
| Small VPS (Hetzner Cloud, DigitalOcean, Vultr, Linode, and similar) | A few dollars a month, predictable. Pick x86 unless you want to test ARM. |
| A spare machine at home plus a tunnel (Cloudflare Tunnel, Tailscale Funnel) | Free. Avoids opening ports. |

Check the provider's current pricing and free-tier terms yourself; they change.

Sizing: 1 vCPU and 2 GB RAM is a comfortable minimum (Postgres, Redis, the app and the MCP subprocess). 1 GB can work with swap but is tight. 10 GB of disk is plenty.

## 2. Prepare the machine

1. Create an Ubuntu 22.04 or 24.04 VM and a DNS `A` record for the demo host name (for example `demo.example.com`) pointing at it.
2. In the **cloud provider's firewall or security group**, allow inbound 22 (SSH), 80 and 443 only.
   Do not rely on `ufw` for this: Docker publishes ports by editing iptables directly, so a published port such as the backend's `8000:8000` stays reachable even when `ufw` says it is closed. Postgres and Redis are already bound to `127.0.0.1` in `docker-compose.yml`; the backend's port 8000 is not, which is why the provider firewall matters.
3. Install Docker Engine and the compose plugin ([docs.docker.com/engine/install](https://docs.docker.com/engine/install/ubuntu/)), then check `docker compose version`.

## 3. Configure

```
git clone https://github.com/Iwesa/pagemaster.git
cd pagemaster
cp .env.example .env
```

Edit `.env`. The values that matter for a public demo:

```
DRY_RUN=true
DEMO_MODE=true
USE_IN_MEMORY=false

# Replace every default password (the compose defaults are public).
POSTGRES_PASSWORD=<random>
MCP_READER_PASSWORD=<random>
REDIS_PASSWORD=<random>

# Closes the raw POST /webhooks/alerts endpoint. The demo UI uses /api/demo/alert, which needs no secret.
ALERT_WEBHOOK_SECRET=<random>

# DEMO_MODE refuses to start while any live messaging credential is set. Blank all of these:
AFRICASTALKING_USERNAME=
AFRICASTALKING_API_KEY=
AFRICASTALKING_WEBHOOK_SECRET=
ONCALL_PHONE_NUMBER=
TELEGRAM_BOT_TOKEN=

# One demo page per visitor must not be swallowed by the global page rate gate (default 6 per minute).
PAGE_RATE_PER_MINUTE=60

# Optional demo tuning: idle time before a visitor's incidents are swept (default 1800 s = 30 minutes).
DEMO_SESSION_TTL_SECONDS=1800
```

Generate random values with `openssl rand -hex 24`.

Notes:

- `.env.example` ships placeholder Africa's Talking values (`your-username`, `change-me-api-key`). If you leave them, the app stops at startup with `DEMO_MODE=true refuses live messaging credentials; unset: ...`. That message names variables, never values. Blank them as above.
- `GEMINI_API_KEY` and `OPENAI_API_KEY` are not messaging credentials, and `DEMO_MODE` does not block them. With a key set, each alert makes one summarizer call (3 second cap) to that provider, and anyone who can reach the demo can trigger calls on your key. Leave them blank on a public demo; the pager then shows the `RULE` badge.
- The `ROGUE` and `INJECT` demo alerts come with the demo seed, which compose applies when `DRY_RUN=true`. After editing any `database/*.sql`, run `docker compose down -v` first: the schema and seed run only when the Postgres volume is first created.

## 4. Start

```
docker compose up -d --build --wait
curl -s http://127.0.0.1:8000/readyz
```

`/readyz` should answer `200` with `"dry_run":true` and `"demo_mode":true`. If the backend container exits, read why:

```
docker compose logs backend | tail -n 30
```

## 5. HTTPS

Browsers only keep a `Secure` cookie over HTTPS, so put a TLS proxy in front. The simplest option is Caddy on the host network, which gets and renews a certificate by itself (DNS must already point at the machine, and ports 80 and 443 must be open):

```
docker run -d --name caddy --restart unless-stopped --network host \
  -v caddy_data:/data \
  caddy:2 caddy reverse-proxy --from demo.example.com --to 127.0.0.1:8000
```

Then open `https://demo.example.com/`. The session cookie `pm_demo` is `HttpOnly`, `SameSite=Lax`, scoped to `/api/demo`, and gets the `Secure` flag when the request arrives over HTTPS (Caddy sends `X-Forwarded-Proto`).

Once Caddy works, close port 8000 in the provider firewall if it was ever open.

## 6. Check that isolation works

Each browser should see only its own incidents. From any machine:

```
curl -s -c jar -X POST https://demo.example.com/api/demo/alert \
  -H 'Content-Type: application/json' \
  -d '{"service_name":"auth-db","error_code":"DB_POOL_EXHAUSTED"}'
curl -s -b jar https://demo.example.com/api/demo/incidents      # your incident
curl -s https://demo.example.com/api/demo/incidents             # no cookie: an empty list (reads never create a session)
curl -s -b jar -X POST https://demo.example.com/api/demo/reset  # {"status":"reset","cleared":1,"ended":1}
```

Deduplication is per session: two visitors can run the same alert (for example AUTH-DB) at the same time, each with their own incident and page, while a visitor who presses the same button twice is deduplicated. The session id, hashed, is part of the Redis lock key and of the unique index on active incidents (`incidents.demo_scope`).

`scripts/smoke_compose.sh` expects the unscoped demo routes, so it works with `DEMO_MODE=false` only.

## 7. What the demo mode does and does not clean up

- A session starts when a browser fires its first alert (`POST /api/demo/alert` sets the `pm_demo` cookie). Reads without a cookie return empty results and create nothing, so probing cannot fill the registry.
- Sessions live in the app's memory and expire after 30 minutes idle (`DEMO_SESSION_TTL_SECONDS`). A sweep runs every 60 seconds (`DEMO_SWEEP_INTERVAL_SECONDS`), forgets the session, and fails any of its incidents that are still active, which frees their alert for the next visitor. **Reset demo** does the same on demand for one visitor.
- Limits: 500 sessions, 20 incidents per session and 50 live (active) incidents across all sessions. Past that the API answers `503` or `429`; the pager shows "DEMO BUSY, TRY AGAIN" or "SEND FAILED" on its display for 4 seconds. A repeat of an alert that is already running is still deduplicated at the cap.
- A page nobody answers (`AWAITING_APPROVAL`) expires after 5 minutes in demo mode (sooner if `APPROVAL_TTL_SECONDS` is shorter), checked by the same sweep, so a visitor who walks away does not hold a slot under the cap.
- After pulling this change, recreate the database volume (`docker compose down -v`) or re-run `scripts/apply_schema.sh`: `database/10_schema.sql` adds the `demo_scope` column and replaces the active-fingerprint index.
- A restart forgets every session.
- The audit trail is append-only by design (a database trigger refuses updates and deletes), so incident and audit rows stay in Postgres after a reset. To wipe them, recreate the volume. This deletes all data:

  ```
  docker compose down -v && docker compose up -d --wait
  ```

  A weekly cron entry that runs this keeps a public demo from growing without bound.

## 8. Operate

| Task | Command |
| --- | --- |
| Update | `git pull && docker compose up -d --build --wait` |
| Logs | `docker compose logs -f backend` |
| Status | `docker compose ps` and `curl -s http://127.0.0.1:8000/readyz` |
| Stop | `docker compose down` (keeps data) |

Security checklist for a public host:

- Strong, unique values for the three passwords and `ALERT_WEBHOOK_SECRET`; `.env` is git-ignored, keep it that way.
- Only 22, 80 and 443 open at the provider firewall; SSH by key.
- `DEMO_MODE=true` with every messaging credential blank. This is enforced at startup, but check `/readyz` shows `demo_mode`.
- No `GEMINI_API_KEY` or `OPENAI_API_KEY` unless you accept strangers spending its quota.
- There is no built-in request rate limit. If abuse matters, add one at the proxy or provider level.
