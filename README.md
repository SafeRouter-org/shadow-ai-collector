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
SAM_TOKEN=change-me SAM_ADMIN_TOKEN=admin-change-me node server.js
# [collector] listening on http://127.0.0.1:8787
# (set SAM_HOST=0.0.0.0 to accept connections from the network)
```

Then configure the Shadow AI Monitor extension (`shadow-ai-monitor`) to report
to it — via managed policy (`governance.endpoint` and `governance.token`) or
the options page:

- **Endpoint:** `https://collector.example.internal/events`
- **Token:** the same value as `SAM_TOKEN` (sent as `authorization: Bearer …`)

For local testing the dashboard is at `http://localhost:8787/`.

That is the bare-host path; for a full small-team deployment — Docker
Compose, automatic HTTPS and scheduled backups — follow the detailed
**[QUICKSTART.md](QUICKSTART.md)**.

### Configuration

| Env var             | Default          | Meaning                                             |
| ------------------- | ---------------- | --------------------------------------------------- |
| `SAM_TOKEN`         | _(unset)_        | Ingest bearer token for `POST /events`. Unset ⇒ **the server refuses to start** — unauthenticated ingest must be opted into explicitly (next row), never defaulted. |
| `SAM_ALLOW_UNAUTHENTICATED_INGEST` | `false` | Development escape hatch: `true` permits starting without `SAM_TOKEN`, with a loud startup warning. Any client that can reach the port can then submit events — never set this on an exposed deployment. |
| `SAM_TOKEN_PREVIOUS`| _(unset)_        | Second ingest token, accepted alongside `SAM_TOKEN` during rotation; remove it once every device has the new token. |
| `SAM_ADMIN_TOKEN`   | _(unset)_        | Read-API token (`/api/*`, dashboard data, CSV/OCSF). Unset ⇒ reads fail closed with 403 — never open. |
| `SAM_HOST`          | `127.0.0.1`      | Listen address. The Docker image sets `SAM_HOST=0.0.0.0`; on a bare host prefer the loopback default and front it with a proxy. |
| `SAM_PORT`          | `8787`           | Listen port.                                        |
| `SAM_DB`            | `./collector.db` | SQLite file path (`:memory:` for ephemeral).        |
| `SAM_SLACK_WEBHOOK` | _(unset)_        | Slack incoming-webhook URL for blocked-event alerts.|
| `SAM_TEAMS_WEBHOOK` | _(unset)_        | Teams incoming-webhook URL for the same.            |
| `SAM_MAX_DAYS`      | `180`            | Retention window; older events are deleted on startup and every 6h. `0` disables. |
| `SAM_RATE_EVENTS`   | `20000`          | Ingest rate cap: events per key per minute (fixed window, in memory). The ingest token is shared by every browser, so the default covers a whole fleet's post-outage backlog drain, not one client's buffer; lower it on constrained deployments. |

## HTTP API

The read APIs below are guarded by the **admin token** — send
`authorization: Bearer <SAM_ADMIN_TOKEN>`; the ingest token lives in every
employee's browser and must not be able to read the dashboard. Reads fail
closed: with no `SAM_ADMIN_TOKEN` configured they answer 403.

Export endpoints support incremental pulls in two forms:

- **`?cursor=<opaque>` (recommended)** — a keyset cursor over
  `(received_at, event_id)`, the same pair every page is ordered and
  filtered by. A full batch can share one arrival instant, so a
  timestamp-only cursor can skip same-batch rows; the event id breaks the
  tie. Start a walk with `?limit=n&walk=1` (any cursor implies it); a full
  page **of a walk** answers with an `x-next-cursor` header — the default
  newest-first view never sends it, because the cursor orders by arrival
  and following it there would skip or repeat events. The walk is done
  when it doesn't. Cursor pages are ordered by arrival (oldest first).
- **`?received_after=<ISO instant>`** — deprecated timestamp filter,
  approximate under paging; fine for simple one-shot pulls.

| Method & path | Description |
| --- | --- |
| `OPTIONS /events` | CORS preflight, answered without auth (agents run in browsers without host permissions for the collector): 204 with `Access-Control-Allow-Origin: *` and allowed headers `authorization, content-type`. |
| `POST /events` | Ingest. Body: `{"schemaVersion":1,"events":[…]}` — a single bare event object is also tolerated. Requires `authorization: Bearer <token>` when `SAM_TOKEN` is set. Responds `{"accepted":n,"duplicates":n,"invalid":n,"storageFailed":n,"errors":[…]}`; `errors` is capped at 20 entries of `{eventId, error, kind}` — `kind` is `schema` (permanent rejection, counted in `invalid`) or `storage` (retryable, counted in `storageFailed`). Bodies over 1 MB are rejected with 413. Rate limited to 20,000 events per key per minute by default (`SAM_RATE_EVENTS` to change; fixed window, in memory) — a batch that would cross it gets 429 + `Retry-After` seconds and nothing is stored or consumed; the key is the presented token, so a device still on the previous token during rotation has its own bucket. |
| `POST /enroll` | Optional device enrollment: `authorization: Bearer <enrollment token>`, body `{schemaVersion, platform, deviceId, agentVersion}`. Answers `{schemaVersion:1, credential}` (shown once) or 401/403. The returned credential works as the `POST /events` bearer in place of the shared token. Only hashes are stored. |
| `GET/POST /api/enrollment-tokens` | Admin. `GET` lists invitations (id, note, dates — never token material); `POST {note, ttlDays}` mints one and returns the plaintext **once**: `{id, token, note, createdAt, expiresAt}`. |
| `POST /api/enrollment-tokens/:id/revoke` | Admin. A revoked invitation can no longer enroll. |
| `GET /api/devices` | Admin. The fleet: device id, platform, agent version, enrolled / last seen / revoked / re-enrolled. Never credential material. |
| `POST /api/devices/:id/revoke` | Admin. That device's credential stops authenticating immediately. |
| `POST /api/devices/:id/allow-reenrollment` | Admin. Lifts the refusal for one re-enrollment of a revoked device (the device still needs a changed enrollment token before its agent retries). |
| `GET /api/heartbeats` | Admin. The last liveness ping per device id: `{deviceId, agentVersion, firstSeenAt, lastSeenAt}`. Fed by the optional `heartbeat` envelope field (below). |
| `GET/POST /api/decisions` | Admin governance decisions over exception requests. `GET` lists with the *effective* status (an expired approval reports `reviewing`, `storedStatus` keeps `approved`); `?status=` filters it. `POST` creates: `{subject:{kind,key}, status, owner, reviewDue, reason, policyRef, decidedBy}`. `reviewDue` is required on `approved`. |
| `GET/POST /api/decisions/:id` | Admin. Read one (effective status) or update it with the same fields; the stored record is never rewritten by expiry. |
| `GET /api/stats?days=30` | Aggregates over the `days` window (1–365): `totals {events, blocked, devices}`, plus fixed `last24h` / `last7d` convenience windows, `byDay [{day, events, blocked}]`, `bySite [{site, events, blocked, topClass}]`, `byClass [{klass, events, strong}]`, and `ingest` rejection counters. |
| `GET /api/events?limit=50&action=blocked&type=exception-request&flagged=1` | Newest-first events, `limit` capped at 500. Filters combine; `flagged=1` means *blocked or exception-request*. Returns a bare JSON array. |
| `GET /api/events.csv` | CSV of the last 10,000 events (header row; `classes` JSON in one cell). Newest first. Cursor: `received_after`. Every event carries `submission_id` (upload/drop only), so a submission's two events group in the export. |
| `GET /api/ocsf?days=30` | Array of OCSF v1.1-style findings (below), capped at 1,000, newest first. |
| `GET /`, `/index.html`, `/app.js`, `/style.css` | The dashboard. Anything else under `/` is 404. |
| `GET /health` | `{"ok":true}`. |

The envelope may also carry an optional `heartbeat` object
(`{deviceId, agentVersion, ts}`) next to `events`. It is liveness metadata,
not an event: it is never validated as one, never counted in `accepted` or
`invalid`, and a malformed one is ignored rather than rejecting the batch. A
zero-event batch with a heartbeat is a valid no-op for any v1 collector; one
that does not know the field simply drops it. `GET /api/heartbeats` lists the
last ping per device.

Event fields accepted (unknown fields are dropped): `eventId`, `ts` (invalid or
missing is coerced to server time), `site`, `app`, `type`
(`paste|drop|upload|visit|exception-request`), `action`
(`allowed|audited|warned|blocked`), `classes` (class → count), `totalIdentifiers`,
`strongIdentifiers`, `strongClasses` (optional per-class split of the strong
count; sum must equal `strongIdentifiers` when both are present), `bytes`,
`scannedBytes`, `unscannedFiles`, `submissionId` (upload/drop only:
identifies the submission across the at-most-two events it reports; group
by `deviceId` + `submissionId`), `relatedEventId`,
`deviceId`, `agentVersion`, `subject {user, email}`.

## The contract (`spec/`)

`POST /events` and `GET /health` are a **shared, versioned contract** —
`spec/openapi.yaml` and `spec/event-envelope.schema.json` — not just this
service's API. The Rust production collector in the SafeRouter stack and
any future port implement the same surface; a contract change is a PR to
`spec/` first, implementations follow.

`spec/conformance/run.mjs` is a black-box suite (15 checks open mode,
19 with a token) that certifies any implementation over plain HTTP:

```sh
SAM_DB=/tmp/c.db SAM_PORT=8791 node server.js &
BASE_URL=http://localhost:8791 node spec/conformance/run.mjs
```

See `spec/README.md` for what is normative versus reference-only, and
the versioning rules.

## OCSF mapping notes

`GET /api/ocsf` maps each event to a best-effort **OCSF "Data Security
Finding"** (class_uid `2006`, category_uid `2` Findings); see
[schema.ocsf.io](https://schema.ocsf.io/classes/data_security_finding),
verified against OCSF 1.6.0 and the live schema. Earlier versions mapped to
class `2017` "Data Loss Prevention" with `activity_id: 2` ("Report") — the
wrong class, which SIEMs would not parse. Fixed choices, all documented in
`ocsf.js`:

- `activity_id: 1` ("Create") always — each stored event becomes one new,
  immutable finding: the extension reports enforcement decisions, it does
  not update or close findings.
- `severity_id` comes from the action: allowed→1 Informational, audited→2 Low,
  warned→3 Medium, blocked→4 High. Volume is *not* factored in; it lives in
  `attrs` for the SIEM to threshold on.
- `time` is epoch milliseconds; `finding_info.uid` and `metadata.uid` carry
  the event id (dedupe-safe); `metadata.product` identifies the extension
  version; `metadata.version` is the OCSF schema version targeted (1.6.0).
- The site goes into `resources[0].name` — OCSF has no first-class
  "third-party web app" resource, and endpoint objects would misstate a
  browser paste as a network flow.
- A known device id goes into `device` with `type_id: 99` ("Other") and
  `type: "browser"` — the pinned v1.6.0 dictionary enumerates only
  Unknown/Other for `type_id`, and the specific value rides the `type`
  string. A user context goes into `actor.user` (the class's schema-correct
  place for the person implicated — there is no top-level `user`
  attribute on this class).
- `attrs` is a **non-standard** extension object carrying `event_type`,
  per-class `classes`, and byte counts. OCSF purists would use `unmapped` or a
  proper extension schema; `attrs` keeps the counts flat and queryable.
- Every emitted finding is validated in CI against the **pinned OCSF
  1.6.0 schema** committed under `spec/ocsf/` (class chain, dictionary,
  categories, referenced objects — provenance and re-pinning in
  `spec/ocsf/README.md`). Required attributes, enum values, string
  siblings, the `type_uid` composition, object sub-structure, and the
  non-standard surface (exactly one: `attrs`) are all checked.

Caveat: this is a pragmatic export for SIEM eyeballing, not a certified OCSF
producer. If you need strict conformance, transform `attrs` → `unmapped` on
your side.

## Dashboard

Shows totals for 24h/7d, blocked counts, distinct devices, a by-site table
(events, blocked, most-seen class), a by-class table, and the 50 most recent
blocked/exception events **with their subject and relatedEventId**, so an
exception request can be triaged against the event it contests. The page
prompts for the admin token and keeps it in sessionStorage. Refreshes every
30 seconds; day windows are UTC.

The fleet (`/api/devices`) and governance decisions (`/api/decisions`) are
API-only in this version: manage them with the documented endpoints until
the dashboard grows panels for them.

## Honest limitations

- **Single process, single SQLite file.** Fine for tens of browsers batching
  every few minutes. If you outgrow that, the answer is a real queue and a
  warehouse — not sharding this.
- **Backups must use SQLite's backup mechanism, not a file copy.** The
  database runs in WAL mode, so `cp collector.db backup.db` can miss
  whatever is still in `collector.db-wal`. Use
  `sqlite3 collector.db ".backup 'backup.db'"` (or `VACUUM INTO`) for a
  consistent snapshot.
- **One shared bearer token remains the default path.** Device enrollment is
  opt-in: without an enrollment token in policy, every reporter shares the
  ingest token and events are forgeable by anyone holding it. With
  enrollment, each browser profile gets its own revocable credential, but a
  shared token configured alongside still works (the migration path), and
  there is no per-user identity: admin actions are authenticated by the admin
  token only, so a decision's `decidedBy` is a caller-supplied display name,
  not a verified identity. Treat this data as **awareness telemetry, not
  evidence-grade audit** until a portal with real accounts sits in front.
- **No TLS.** Put a reverse proxy (Caddy/nginx) in front; the extension can
  only send tokens it trusts to an `https://` endpoint in practice.
- **The `strong` column is approximate for old events.** Since 1c-2 events
  may carry `strongClasses`, the per-class split, which `byClass.strong`
  sums exactly. Events without the split keep the event-level total out of
  class rows unless the event has exactly one class (where the attribution
  is unambiguous); a multi-class legacy event's strong total stays at the
  event level rather than being counted into every class row.
- Webhook alerts are fire-and-forget with no retries; the next blocked batch
  re-notifies anyway, and retry storms are worse than a missed duplicate.

## Threat model

This service **holds metadata only — no content, by construction**: the event
schema carries counts and hostnames, and the collector enforces that by
whitelisting fields. Still, metadata is sensitive (it reveals *who is pasting
what where*), so:

- deploy it **inside the perimeter** — a VLAN or VPN, not the public internet;
- terminate **TLS in front** of it and keep the bearer token secret;
- **ingest fails closed**: without `SAM_TOKEN` the server refuses to start;
  open ingest exists only behind the explicit
  `SAM_ALLOW_UNAUTHENTICATED_INGEST=true` development opt-in;
- **rotate the ingest token** without dropping events: set `SAM_TOKEN` to
  the new value and `SAM_TOKEN_PREVIOUS` to the old one, redeploy the new
  token to devices, then remove `SAM_TOKEN_PREVIOUS`. (The agent pauses on
  401s — the queue is kept and delivery resumes when a device picks up the
  new token; without `SAM_TOKEN_PREVIOUS`, rotation pauses every
  not-yet-updated device until it does);
- reads are guarded by a **separate admin token** (`SAM_ADMIN_TOKEN`) and
  fail closed when it is unset; the ingest token must never grant reads;
- **enrollment secrets are stored hashed** (sha-256), the plaintext is shown
  once, and only the admin token can mint or revoke invitations and devices.
  A revoked device's credential stops authenticating immediately; the
  device's row is kept so the fleet history is not silently rewritten;
- bind deliberately: the default is `127.0.0.1`; `SAM_HOST=0.0.0.0` (or the
  Docker image) exposes the port to the network by intent;
- retention (`SAM_MAX_DAYS`, default 180 days) bounds how much history a
  compromise of the host exposes.

## Deployment

Single container by hand:

```sh
docker build -t shadow-ai-collector .
docker run -p 8787:8787 -v collector-data:/data \
  -e SAM_TOKEN=change-me \
  -e SAM_ADMIN_TOKEN=admin-change-me \
  shadow-ai-collector
```

Set **both** tokens, as in the quickstart above: without `-e SAM_TOKEN=…`
the container exits immediately with
`refusing to start: no ingest token configured` (the fail-closed default,
not a bug), and without `-e SAM_ADMIN_TOKEN=…` the dashboard and every
read API answer `403` — ingest works but nothing can be viewed. For
throwaway local testing only, add `-e SAM_ALLOW_UNAUTHENTICATED_INGEST=true`
to run without a `SAM_TOKEN`.

For a small team, `deploy/` wraps this in a one-command stack — Compose,
Caddy for automatic HTTPS, a named volume and a WAL-safe backup cron.
Follow the detailed **[QUICKSTART.md](QUICKSTART.md)**.

## Development

```sh
node --test              # built-in test runner, in-memory store, <5s
npm run test:conformance # black-box contract suite, against a running instance
```
