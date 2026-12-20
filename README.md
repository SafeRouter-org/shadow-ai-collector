# Shadow AI Monitor — reference collector

A small self-hosted service that receives the metadata events the Shadow AI
Monitor browser extension already produces, stores them in SQLite, and serves
a plain dashboard so a compliance lead can see shadow-AI usage by **site**,
**identifier class**, and **action** (allowed / audited / warned / blocked).

Zero runtime dependencies: Node's built-in `http` and `node:sqlite` modules
only. No frameworks, no CDN assets — the dashboard works air-gapped, and the
whole service is small enough to audit in one sitting.

**The collector holds metadata only.** The extension's event schema has no
field for prompt or file content, and the collector would reject one that
appeared: validation whitelists known fields and drops everything else.

## Quickstart

```sh
SAM_TOKEN=change-me node server.js
# [collector] listening on http://0.0.0.0:8787
```

Then point the extension at it (managed policy `governance.endpoint`, or the
options page):

- **Endpoint:** `https://collector.example.internal/events`
- **Token:** the same value as `SAM_TOKEN` (sent as `authorization: Bearer …`)

For local testing the dashboard is at `http://localhost:8787/`.

### Configuration

| Env var             | Default          | Meaning                                             |
| ------------------- | ---------------- | --------------------------------------------------- |
| `SAM_TOKEN`         | _(unset)_        | Bearer token for `POST /events`. Unset ⇒ auth disabled (a startup warning is logged). |
| `SAM_PORT`          | `8787`           | Listen port.                                        |
| `SAM_DB`            | `./collector.db` | SQLite file path (`:memory:` for ephemeral).        |
| `SAM_SLACK_WEBHOOK` | _(unset)_        | Slack incoming-webhook URL for blocked-event alerts.|
| `SAM_TEAMS_WEBHOOK` | _(unset)_        | Teams incoming-webhook URL for the same.            |
| `SAM_MAX_DAYS`      | `180`            | Retention window; older events are deleted on startup and every 6h. `0` disables. |

## HTTP API

| Method & path | Description |
| --- | --- |
| `POST /events` | Ingest. Body: `{"schemaVersion":1,"events":[…]}` — a single bare event object is also tolerated. Requires `authorization: Bearer <token>` when `SAM_TOKEN` is set. Responds `{"accepted":n,"duplicates":n,"invalid":n,"errors":[…]}`; `errors` is capped at 20 entries of `{eventId, error}` while `invalid` counts them all. Bodies over 1 MB are rejected with 413. |
| `GET /api/stats?days=30` | Aggregates over the `days` window (1–365): `totals {events, blocked, devices}`, plus fixed `last24h` / `last7d` convenience windows, `byDay [{day, events, blocked}]`, `bySite [{site, events, blocked, topClass}]`, `byClass [{klass, events, strong}]`, and `ingest` rejection counters. |
| `GET /api/events?limit=50&action=blocked&type=exception-request&flagged=1` | Newest-first events, `limit` capped at 500. Filters combine; `flagged=1` means *blocked or exception-request*. Returns a bare JSON array. |
| `GET /api/events.csv` | CSV of the last 10,000 events (header row; `classes` JSON in one cell). Newest first. |
| `GET /api/ocsf?days=30` | Array of OCSF v1.1-style findings (below), capped at 1,000, newest first. |
| `GET /`, `/index.html`, `/app.js`, `/style.css` | The dashboard. Anything else under `/` is 404. |
| `GET /health` | `{"ok":true}`. |

Event fields accepted (unknown fields are dropped): `eventId`, `ts` (invalid or
missing is coerced to server time), `site`, `app`, `type`
(`paste|drop|upload|visit|exception-request`), `action`
(`allowed|audited|warned|blocked`), `classes` (class → count), `totalIdentifiers`,
`strongIdentifiers`, `bytes`, `scannedBytes`, `unscannedFiles`, `relatedEventId`,
`deviceId`, `agentVersion`, `subject {user, email}`.

## The contract (`spec/`)

`POST /events` and `GET /health` are a **shared, versioned contract** —
`spec/openapi.yaml` and `spec/event-envelope.schema.json` — not just this
service's API. The Rust production collector in the SafeRouter stack and
any future port implement the same surface; a contract change is a PR to
`spec/` first, implementations follow.

`spec/conformance/run.mjs` is a black-box suite (14 checks open mode,
17 with a token) that certifies any implementation over plain HTTP:

```sh
SAM_DB=/tmp/c.db SAM_PORT=8791 node server.js &
BASE_URL=http://localhost:8791 node spec/conformance/run.mjs
```

See `spec/README.md` for what is normative versus reference-only, and
the versioning rules.

## OCSF mapping notes

`GET /api/ocsf` maps each event to a best-effort **OCSF v1.1 "Data Loss
Prevention"** finding (class_uid `2017`); see
[schema.ocsf.io](https://schema.ocsf.io/classes/data_loss_prevention). Fixed
choices, all documented in `ocsf.js`:

- `activity_id: 2` ("Report") always — the extension reports enforcement
  decisions; it does not perform dispositions itself.
- `severity_id` comes from the action: allowed→1 Informational, audited→2 Low,
  warned→3 Medium, blocked→4 High. Volume is *not* factored in; it lives in
  `attrs` for the SIEM to threshold on.
- `time` is epoch milliseconds; `metadata.uid` is the event id (dedupe-safe);
  `metadata.product` identifies the extension version.
- The site goes into `resources[0].name` — OCSF has no first-class
  "third-party web app" resource, and endpoint objects would misstate a
  browser paste as a network flow.
- `attrs` is a **non-standard** extension object carrying `event_type`,
  per-class `classes`, and byte counts. OCSF purists would use `unmapped` or a
  proper extension schema; `attrs` keeps the counts flat and queryable.

Caveat: this is a pragmatic export for SIEM eyeballing, not a certified OCSF
producer. If you need strict conformance, transform `attrs` → `unmapped` on
your side.

## Dashboard

Shows totals for 24h/7d, blocked counts, distinct devices, a by-site table
(events, blocked, most-seen class), a by-class table, and the 50 most recent
blocked/exception events. Refreshes every 30 seconds.

## Honest limitations

- **Single process, single SQLite file.** Fine for tens of browsers batching
  every few minutes. If you outgrow that, the answer is a real queue and a
  warehouse — not sharding this.
- **One shared bearer token.** Every reporter shares it; rotating it rotates
  everyone. There is no per-device auth.
- **No TLS.** Put a reverse proxy (Caddy/nginx) in front; the extension can
  only send tokens it trusts to an `https://` endpoint in practice.
- **The `strong` column is approximate.** Events carry one strong-identifier
  total, not per-class counts, so `byClass.strong` sums it over events
  containing the class — triage signal, not attribution.
- Webhook alerts are fire-and-forget with no retries; the next blocked batch
  re-notifies anyway, and retry storms are worse than a missed duplicate.

## Threat model

This service **holds metadata only — no content, by construction**: the event
schema carries counts and hostnames, and the collector enforces that by
whitelisting fields. Still, metadata is sensitive (it reveals *who is pasting
what where*), so:

- deploy it **inside the perimeter** — a VLAN or VPN, not the public internet;
- terminate **TLS in front** of it and keep the bearer token secret;
- **rotate the token** when a laptop or admin leaves;
- the dashboard and CSV export have the same auth story as the ingest token —
  anyone who can reach the port can read aggregate behavior, so do not bind
  it to a shared network unprotected;
- retention (`SAM_MAX_DAYS`, default 180 days) bounds how much history a
  compromise of the host exposes.

## Development

```sh
node --test              # built-in test runner, in-memory store, <5s
npm run test:conformance # black-box contract suite, against a running instance
```

Docker:

```sh
docker build -t saferouter-collector .
docker run -p 8787:8787 -v collector-data:/data -e SAM_TOKEN=change-me saferouter-collector
```
