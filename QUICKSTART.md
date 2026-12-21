# Quick start — small-team deployment

A one-command stack: the collector, Caddy for automatic HTTPS, a named
volume for the SQLite file, and a WAL-safe backup. Sized for roughly
**10–50 people**.

Nothing in `server.js` changes — the collector stays on an internal Docker
bridge and is reached only through the proxy. If you would rather run the
service by hand, see the [Deployment section of the README](README.md#deployment).

## What you get

| Piece | Role |
| --- | --- |
| `deploy/docker-compose.yml` | The stack: collector + Caddy, wired together |
| `deploy/Caddyfile` | TLS termination, HSTS and other security headers, reverse proxy |
| `deploy/.env.example` | Copy to `.env`; holds the domain and the two tokens |
| `deploy/backup.sh` | WAL-safe snapshot of the database (for cron) |

## Prerequisites

- Docker with Compose v2 (`docker compose version`). Any host works —
  Docker Engine with the Compose plugin on Linux, or Docker Desktop on
  macOS/Windows. The stack is OS-agnostic; only the scheduling and backup
  snippets below are written for a Unix shell (see *Backups* for the
  macOS/Windows note).
- A **hostname** whose DNS `A`/`AAAA` record points at the host, for a real
  certificate. For a LAN/VPN-only deployment you can use internal TLS
  instead (step 3).
- Ports **80** and **443** reachable from the public internet so Caddy can
  complete the ACME challenge and renew automatically.

## 1. Get the code

```sh
git clone https://github.com/saferouter/shadow-ai-collector.git
cd shadow-ai-collector/deploy
```

## 2. Create the environment file

Copy the template and fill in two **distinct** random tokens in one paste:

```sh
[ -f .env ] || cp .env.example .env

SAM_TOKEN="$(openssl rand -hex 32)"
SAM_ADMIN_TOKEN="$(openssl rand -hex 32)"

tmp="$(mktemp)"
sed -e "s/^SAM_TOKEN=.*/SAM_TOKEN=${SAM_TOKEN}/" \
    -e "s/^SAM_ADMIN_TOKEN=.*/SAM_ADMIN_TOKEN=${SAM_ADMIN_TOKEN}/" \
    .env > "$tmp" && mv "$tmp" .env
```

It runs in any POSIX shell — Linux, macOS and Git Bash on Windows (use
`Copy-Item` instead of `cp` in PowerShell). Writing via a temp file avoids
the `sed -i` difference between GNU and BSD/macOS. `^SAM_TOKEN=` will not
touch a `SAM_TOKEN_PREVIOUS=` line, and any source of 32 random bytes will
do: the only requirement is that the two tokens differ.

Then set the domain in `.env` (the two tokens are already in place):

```sh
COLLECTOR_DOMAIN=shadow-ai.example.com
```

Compose **refuses to start** if `SAM_TOKEN`, `SAM_ADMIN_TOKEN` or
`COLLECTOR_DOMAIN` is missing — that is the collector's fail-closed posture
by design, not a bug.

## 3. (LAN/VPN only) switch to internal TLS

If the host is not reachable from the public internet, edit
`deploy/Caddyfile` and replace the first line — `{$COLLECTOR_DOMAIN} {` —
with:

```
:443
tls internal
```

Caddy will issue a certificate from its own local CA instead of ACME, and you
reach the service at `https://<host>` (clients must trust that CA).

## 4. Start it

```sh
docker compose up -d
docker compose ps            # collector should become "healthy"
docker compose logs -f caddy # watch the certificate being issued
```

Your data lives in the `collector-data` volume; `docker compose down` keeps
it, `docker compose down -v` destroys it.

## 5. Verify

```sh
# liveness
curl -fsS https://$COLLECTOR_DOMAIN/health            # {"ok":true}

# ingest one event with the ingest token
curl -fsS https://$COLLECTOR_DOMAIN/events \
  -H "authorization: Bearer $SAM_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"schemaVersion":1,"events":[{"eventId":"smoke-1","site":"example.com","type":"paste","action":"blocked"}]}'
# → {"accepted":1,"duplicates":0,"invalid":0,"storageFailed":0,"errors":[]}

# read it back with the admin token
curl -fsS https://$COLLECTOR_DOMAIN/api/stats \
  -H "authorization: Bearer $SAM_ADMIN_TOKEN"
```

Open `https://$COLLECTOR_DOMAIN/` in a browser and paste the **admin** token
when prompted. The dashboard keeps it in `sessionStorage` for the tab only.

## 6. Configure shadow-ai-monitor to communicate with it

The browser agent (`saferouter/shadow-ai-monitor`) needs two values — and
only the **ingest** token ever goes in a browser:

- **Endpoint:** `https://$COLLECTOR_DOMAIN/events` — HTTPS only; the agent
  discards a plain-`http://` endpoint.
- **Token:** the `SAM_TOKEN` from `.env`, sent as
  `authorization: Bearer …`.

The **`/events` path is part of the endpoint**: the collector only accepts
ingest at that exact path, and anything else — a bare host, a typo, a
trailing slash missing — answers `404 not found` and no event is ever
stored. The agent keeps the batch queued and retries, so correcting the
URL later still delivers everything that was held.

`SAM_ADMIN_TOKEN` is *not* an agent setting: it guards the dashboard and
the `/api/*` reads, and never leaves you.

### Per device (small rollout)

1. Install the extension — `chrome://extensions` → Developer mode → *Load
   unpacked* → the repo directory, or force-install it from your admin
   console.
2. Click the extension → **Open settings**.
3. In **Governance system**: **Event endpoint** =
   `https://$COLLECTOR_DOMAIN/events`, **Bearer token** = your `SAM_TOKEN`.
   Leave **Remote policy URL** empty unless you serve a policy document.
4. **Save.** The browser asks for site access to *only* the origins you
   configured. Grant it → **full** delivery (requests bypass CORS; any
   collector works). Decline → **limited** — still fine here, because the
   collector sends permissive CORS headers. The popup shows which mode is
   in effect.

### Whole fleet (managed policy)

Push the same two values as managed policy so they can't be changed
per-device (Google Workspace: Admin console → Chrome → Settings → Users &
browsers; Intune: the ADMX-backed extension key):

```json
{
  "governance": {
    "endpoint": "https://$COLLECTOR_DOMAIN/events",
    "token": "<SAM_TOKEN from .env>"
  }
}
```

Managed policy wins over the options page and over any remote policy
document; the precedence rules and the full key reference live in
shadow-ai-monitor's `docs/POLICY.md` and `managed-schema.json`.

### Verify delivery

On any monitored site in the agent's registry, paste text containing a
test identifier: expect the in-page warning toast, and the event in the
dashboard within about a minute (the flush alarm) — or press **Send
now** in the popup.

## Operating it

### Rotate the ingest token without dropping events

`SAM_TOKEN` sits in every browser, so plan to rotate it. The old value stays
accepted while `SAM_TOKEN_PREVIOUS` is set:

1. Put the *current* token in `SAM_TOKEN_PREVIOUS`.
2. Put the *new* token in `SAM_TOKEN`.
3. `docker compose up -d` (recreates the collector).
4. Roll the new token out to devices.
5. Once every device has reported with it, clear `SAM_TOKEN_PREVIOUS` and
   `up -d` again.

Devices still on the old token answer `401`, which the agent treats as a
*pause* — the queue is kept and delivery resumes as soon as the device picks
up the new token. With no `SAM_TOKEN_PREVIOUS`, rotation pauses every
not-yet-updated device until it does.

### Backups

The database runs in **WAL mode**, so `cp collector.db backup.db` can miss
data still in `collector.db-wal`. Use the bundled snapshot script, which runs
`VACUUM INTO` inside the container:

```sh
./backup.sh                            # → ./backups/collector-YYYY-MM-DD.db
```

Schedule it daily from the host's crontab (Linux; on a Mac use `launchd`,
on Windows the Task Scheduler — any scheduler that can run the script once
a day):

```cron
0 3 * * * cd /opt/shadow-ai-collector/deploy && ./backup.sh >> backup.log 2>&1
```

Optionally ship `./backups/` off-host; a snapshot on the same disk does not
survive that disk failing.

### Retention

`SAM_MAX_DAYS` (default `180`) deletes events older than the window on every
startup and every 6 hours. `0` disables pruning. Lower it to bound how much
history a host compromise exposes.

### Rate limit

`SAM_RATE_EVENTS` (default `20000`) caps ingest at that many events per key
per minute. The key is the presented token, so every browser shares one
bucket — the default is deliberately fleet-sized so a post-outage backlog
drain doesn't turn into a `429` storm. Lower it only on a constrained host;
a batch over the cap gets `429` and `Retry-After`, and nothing is stored.

### Alerts

Set `SAM_SLACK_WEBHOOK` and/or `SAM_TEAMS_WEBHOOK` to get a message when a
blocked event arrives. Delivery is fire-and-forget with no retries — the next
blocked batch re-notifies anyway.

### Upgrades

```sh
git pull
docker compose up -d --build
```

The `collector-data` volume is preserved across rebuilds, so history survives.

### Logs

```sh
docker compose logs -f collector
docker compose logs -f caddy
```

## Security notes

- Deploy **inside the perimeter** where you can — a VLAN or VPN, not the open
  internet. The proxy just makes TLS and a hostname easy when you need them.
- Keep **both tokens secret**. `SAM_TOKEN` is in every employee's browser;
  `SAM_ADMIN_TOKEN` must never be shared with them.
- **Ingest fails closed** without `SAM_TOKEN`; **reads fail closed** without
  `SAM_ADMIN_TOKEN`. Both are enforced by the service, not the proxy.
- The collector holds **metadata only** — counts and hostnames, never prompt
  or file content. See the README's *Threat model* and *Honest limitations*.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `refusing to start: no ingest token configured` | `SAM_TOKEN` empty in `.env` |
| Dashboard/API returns `403 read access disabled` | `SAM_ADMIN_TOKEN` empty in `.env` |
| Caddy can't get a certificate | DNS not pointed at the host, or ports 80/443 blocked |
| Collector shows `unhealthy` but `/health` works | a custom `SAM_PORT` — the healthcheck follows `SAM_PORT`; re-check `.env` |
| Events vanished after `down` | you ran `docker compose down -v`, which deletes the volume |
| Agents keep retrying a batch | an expected `5xx` (e.g. full disk) — transient; the batch is kept, not lost |

## What this is not

Single-process, one SQLite file — fine for tens of browsers batching every few
minutes, not a warehouse. If you outgrow it, the answer is a real queue and a
datastore, not sharding this. The README's *Honest limitations* section is the
full list.
