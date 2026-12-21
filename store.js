/*
 * Shadow AI Monitor collector — storage (SQLite via node:sqlite).
 *
 * Owns the schema and every SQL statement; nothing else in the service
 * writes SQL. One file-per-firm deployment means SQLite is the right
 * engine: zero admin, single-file backups, and write volume is tiny
 * (a 20-event batch every few minutes per browser, at most).
 *
 * Dedupe is the primary key on event_id: the extension retries batches on
 * flaky networks, so the same eventId arriving twice must count once.
 */

import { DatabaseSync } from 'node:sqlite';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS events (
  event_id           TEXT PRIMARY KEY,      -- dedupe key (reporter's UUID)
  schema_version     INTEGER NOT NULL,
  ts                 TEXT NOT NULL,         -- ISO 8601 UTC, fixed width => lexicographic == chronological
  site               TEXT NOT NULL,
  app                TEXT NOT NULL,
  type               TEXT NOT NULL,         -- paste|drop|upload|visit|exception-request
  action             TEXT NOT NULL,         -- allowed|audited|warned|blocked
  classes            TEXT NOT NULL,         -- JSON object { class -> count }
  strong_classes     TEXT,                  -- JSON { class -> strong count }; NULL on legacy rows
  total_identifiers  INTEGER NOT NULL,
  strong_identifiers INTEGER,               -- NULL when the reporter did not send it
  bytes              INTEGER NOT NULL,
  scanned_bytes      INTEGER,
  unscanned_files    INTEGER,
  related_event_id   TEXT,                  -- exception-request: contested event
  submission_id      TEXT,                  -- upload/drop: links the events of one submission
  device_id          TEXT,                  -- NULL when the profile has none
  agent_version      TEXT NOT NULL,
  subject            TEXT,                  -- JSON { user, email } when policy provides it
  received_at        TEXT NOT NULL          -- collector arrival time (ISO)
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_site ON events(site);
CREATE INDEX IF NOT EXISTS idx_events_action ON events(action);

-- v1 stores predate the per-class strong split (1c-2): add the column
-- without touching existing rows, which keep NULL and aggregate under the
-- legacy single-class rule.

-- Invalid/rejected counters: the number of dropped events is itself
-- compliance-relevant (a reporter silently losing everything is a finding),
-- so it is persisted rather than kept in process memory.
CREATE TABLE IF NOT EXISTS counters (
  name  TEXT PRIMARY KEY,
  value INTEGER NOT NULL
);

-- Why events were rejected, so contract drift is visible as it happens
-- (2026-12-20 review §1-ter follow-up 2: a bare count cannot tell an
-- operator that a deployed extension started sending malformed events).
-- Keys come from the validator's fixed message vocabulary, so the table
-- stays small; storage failures use their SQLite message. Counted per
-- event (first error for schema rejections), matching the invalid
-- counter's unit.
CREATE TABLE IF NOT EXISTS rejection_reasons (
  reason TEXT PRIMARY KEY,
  value  INTEGER NOT NULL
);
`;

const INSERT_SQL = `
INSERT INTO events (
  event_id, schema_version, ts, site, app, type, action, classes, strong_classes,
  total_identifiers, strong_identifiers, bytes, scanned_bytes, unscanned_files,
  related_event_id, submission_id, device_id, agent_version, subject, received_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(event_id) DO NOTHING
`;

const DAY = 24 * 60 * 60 * 1000;

/**
 * Open (or create) the store at `path`. Pass ':memory:' for tests.
 * The bundled node:sqlite ships JSON1, so per-class aggregation runs in
 * SQL with json_each instead of dragging every row into JS.
 */
export function openStore(path) {
  const db = new DatabaseSync(path);
  // WAL buys concurrent readers during dashboard queries; FULL makes the
  // contract's "200 means durably stored" true across power loss (NORMAL
  // would acknowledge commits that a crash can lose). Write volume is tiny
  // (one fsync per batch), so the cost is negligible. Both pragmas are
  // no-ops for an in-memory database.
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA synchronous = FULL');
  db.exec('PRAGMA busy_timeout = 5000');
  db.exec(SCHEMA);
  // Migration for stores created before strong_classes existed (CREATE
  // TABLE IF NOT EXISTS will not add the column to an existing table).
  const columns = db.prepare('PRAGMA table_info(events)').all().map((c) => c.name);
  if (!columns.includes('strong_classes')) {
    db.exec('ALTER TABLE events ADD COLUMN strong_classes TEXT');
  }
  // Same for submission_id (the submission correlation field).
  if (!columns.includes('submission_id')) {
    db.exec('ALTER TABLE events ADD COLUMN submission_id TEXT');
  }
  // Submission correlation: every event of one file submission shares
  // (device_id, submission_id), and pastes/visits carry no submission at
  // all — a partial index keeps their rows out of it. Created here, after
  // the migrations, so it also lands on legacy stores whose table only
  // just gained the column.
  db.exec(`CREATE INDEX IF NOT EXISTS idx_events_submission
    ON events(device_id, submission_id) WHERE submission_id IS NOT NULL`);

  const insert = db.prepare(INSERT_SQL);

  function insertEvents(events, receivedAt = new Date().toISOString()) {
    const result = { accepted: 0, duplicates: 0, errors: [], acceptedEvents: [] };
    if (events.length === 0) return result;
    // One transaction per batch: batches arrive every few minutes, and a
    // single fsync per batch is the difference between trivial and annoying
    // disk load.
    db.exec('BEGIN');
    try {
      for (const e of events) {
        try {
          const info = insert.run(
            e.eventId,
            e.schemaVersion ?? 1,
            e.ts,
            e.site,
            e.app,
            e.type,
            e.action,
            JSON.stringify(e.classes || {}),
            e.strongClasses === undefined ? null : JSON.stringify(e.strongClasses),
            e.totalIdentifiers ?? 0,
            e.strongIdentifiers === undefined ? null : e.strongIdentifiers,
            e.bytes ?? 0,
            e.scannedBytes === undefined ? null : e.scannedBytes,
            e.unscannedFiles === undefined ? null : e.unscannedFiles,
            e.relatedEventId === undefined ? null : e.relatedEventId,
            e.submissionId === undefined ? null : e.submissionId,
            e.deviceId === undefined ? null : e.deviceId,
            e.agentVersion,
            e.subject === undefined ? null : JSON.stringify(e.subject),
            receivedAt
          );
          // Validation ran before this point, so the only expected conflict
          // is the dedupe key; anything else is reported per-event rather
          // than losing the rest of the batch.
          if (info.changes > 0) {
            result.accepted += 1;
            result.acceptedEvents.push(e);
          } else {
            result.duplicates += 1;
          }
        } catch (err) {
          result.errors.push({ eventId: e?.eventId ?? null, error: `storage: ${err.message}` });
        }
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return result;
  }

  // Enforcement metrics never count an exception-request as blocked: an
  // appeal *carries* the contested action for context, but the employee is
  // contesting it — counting it as an enforcement event inflates every
  // blocked metric. The raw event and exports keep it (review trail).
  const BLOCKED_ENFORCED = "(action = 'blocked' AND type != 'exception-request')";

  function totalsSince(sinceIso) {
    return db
      .prepare(
        `SELECT COUNT(*) AS events,
                COALESCE(SUM(${BLOCKED_ENFORCED}), 0) AS blocked,
                COUNT(DISTINCT device_id) AS devices
         FROM events WHERE ts >= ?`
      )
      .get(sinceIso);
  }

  /**
   * Aggregate stats for the dashboard. `days` bounds the byDay/bySite/byClass
   * windows; last24h/last7d are fixed convenience windows so the client needs
   * one request instead of three.
   */
  function stats(days) {
    const now = Date.now();
    const since = new Date(now - days * DAY).toISOString();
    const byDay = db
      .prepare(
        `SELECT substr(ts, 1, 10) AS day,
                COUNT(*) AS events,
                COALESCE(SUM(${BLOCKED_ENFORCED}), 0) AS blocked
         FROM events WHERE ts >= ?
         GROUP BY day ORDER BY day`
      )
      .all(since);
    const bySiteAll = db
      .prepare(
        `SELECT site,
                COUNT(*) AS events,
                COALESCE(SUM(${BLOCKED_ENFORCED}), 0) AS blocked
         FROM events WHERE ts >= ?
         GROUP BY site ORDER BY events DESC, site ASC`
      )
      .all(since);
    // Most-seen class per site. Done as a separate grouped scan rather than a
    // correlated subquery: sites are few, and the JS merge is obvious.
    const siteClasses = db
      .prepare(
        `SELECT e.site AS site, j.key AS klass, SUM(j.value) AS n
         FROM events e, json_each(e.classes) j
         WHERE e.ts >= ?
         GROUP BY site, klass`
      )
      .all(since);
    const topClass = new Map();
    for (const row of siteClasses) {
      const best = topClass.get(row.site);
      // Ties break alphabetically so repeated renders agree.
      if (!best || row.n > best.n || (row.n === best.n && row.klass < best.klass)) {
        topClass.set(row.site, { n: row.n, klass: row.klass });
      }
    }
    // Per-class strong counts (1c-2): the reporter's per-class split is the
    // truth. Legacy rows without it must NOT contribute their event-level
    // strong total to every class row — a multi-class event would be counted
    // once per class. The single-class case is unambiguous, so those rows
    // still attribute the event-level count; a multi-class legacy event
    // stays strong=0 at class level (under-reported there, never inflated;
    // the event-level total remains visible in exports).
    const strongSplit = db
      .prepare(
        `SELECT j.key AS klass, COALESCE(SUM(j.value), 0) AS n
         FROM events e, json_each(COALESCE(e.strong_classes, '{}')) j
         WHERE e.ts >= ? GROUP BY klass`
      )
      .all(since);
    const legacyStrong = db
      .prepare(
        `SELECT j.key AS klass, COALESCE(SUM(e.strong_identifiers), 0) AS n
         FROM events e, json_each(e.classes) j
         WHERE e.ts >= ? AND e.strong_classes IS NULL AND e.strong_identifiers IS NOT NULL
           AND (SELECT COUNT(*) FROM json_each(e.classes)) = 1
         GROUP BY klass`
      )
      .all(since);
    const strongByClass = new Map();
    for (const r of strongSplit) strongByClass.set(r.klass, r.n);
    for (const r of legacyStrong) {
      strongByClass.set(r.klass, (strongByClass.get(r.klass) || 0) + r.n);
    }
    const byClass = db
      .prepare(
        `SELECT j.key AS klass,
                COUNT(*) AS events
         FROM events e, json_each(e.classes) j
         WHERE e.ts >= ?
         GROUP BY klass ORDER BY events DESC, klass ASC`
      )
      .all(since)
      .map((r) => ({ klass: r.klass, events: r.events, strong: strongByClass.get(r.klass) || 0 }));

    return {
      windowDays: days,
      totals: totalsSince(since),
      last24h: pick(totalsSince(new Date(now - DAY).toISOString()), ['events', 'blocked']),
      last7d: totalsSince(new Date(now - 7 * DAY).toISOString()),
      byDay,
      bySite: bySiteAll.slice(0, 50).map((r) => ({
        site: r.site,
        events: r.events,
        blocked: r.blocked,
        topClass: topClass.get(r.site)?.klass ?? null,
      })),
      byClass,
      ingest: {
        invalidEvents: counter('invalid_events'),
        rejectedBatches: counter('rejected_batches'),
        storageFailures: counter('storage_failures'),
        topRejectionReasons: topReasons(5),
      },
    };
  }

  /**
   * Newest-first listing with optional filters. Returns events shaped like
   * the extension's envelope fields (camelCase, classes parsed), which is
   * what both the dashboard and the OCSF export want.
   */
  function listEvents({ limit = 50, action, type, flagged = false, receivedAfter, cursor, arrival } = {}) {
    const where = [];
    const params = [];
    if (action) {
      where.push('action = ?');
      params.push(action);
    }
    if (type) {
      where.push('type = ?');
      params.push(type);
    }
    // "flagged" = the two things a compliance lead actually triages first.
    if (flagged) where.push("(action = 'blocked' OR type = 'exception-request')");
    // Keyset continuation on collector-owned fields: filter and ordering
    // use exactly the same pair, so a page walk can never skip or repeat
    // a row. received_at is per-batch (a whole batch shares one instant),
    // so the event id breaks the tie. Under `arrival` ordering,
    // `received_after` is a consistent lower bound too (it filters the
    // same field the ordering uses).
    if (cursor) {
      where.push('(received_at > ? OR (received_at = ? AND event_id > ?))');
      params.push(cursor.receivedAt, cursor.receivedAt, cursor.eventId);
    } else if (receivedAfter) {
      // Timestamp filter without a cursor: approximate under paging when
      // the ordering is ts (a timestamp-only cursor cannot express "after
      // event X of the same batch"). Kept for simple one-shot pulls;
      // integrations that page use the opaque keyset cursor.
      where.push('received_at > ?');
      params.push(receivedAfter);
    }
    params.push(limit);
    const rows = db
      .prepare(
        `SELECT * FROM events ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
         ${arrival ? 'ORDER BY received_at ASC, event_id ASC' : 'ORDER BY ts DESC, event_id DESC'} LIMIT ?`
      )
      .all(...params);
    return rows.map(rowToEvent);
  }

  /** Raw rows for the CSV export: snake_case columns, classes as JSON text. */
  function rawEvents(limit, receivedAfter, cursor, arrival) {
    const where = [];
    const params = [];
    if (cursor) {
      where.push('(received_at > ? OR (received_at = ? AND event_id > ?))');
      params.push(cursor.receivedAt, cursor.receivedAt, cursor.eventId);
    } else if (receivedAfter) {
      where.push('received_at > ?');
      params.push(receivedAfter);
    }
    params.push(limit);
    return db
      .prepare(
        `SELECT * FROM events ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
         ${arrival ? 'ORDER BY received_at ASC, event_id ASC' : 'ORDER BY ts DESC, event_id DESC'} LIMIT ?`
      )
      .all(...params);
  }

  /**
   * Delete events older than `maxDays` days. Returns the number removed.
   *
   * The window is measured on received_at (collector-owned arrival time),
   * not the reporter's ts: a client-supplied timestamp must not decide how
   * long a row lives in the store.
   */
  function sweepRetention(maxDays) {
    const cutoff = new Date(Date.now() - maxDays * DAY).toISOString();
    return db.prepare('DELETE FROM events WHERE received_at < ?').run(cutoff).changes;
  }

  function bumpCounter(name, n = 1) {
    db.prepare(
      `INSERT INTO counters (name, value) VALUES (?, ?)
       ON CONFLICT(name) DO UPDATE SET value = value + excluded.value`
    ).run(name, n);
  }

  function counter(name) {
    return db.prepare('SELECT value FROM counters WHERE name = ?').get(name)?.value ?? 0;
  }

  // One row per distinct reason, keyed by the validator's message — a
  // rising "classes: required object…" count is contract drift made
  // visible, not a number an operator has to decode from a total.
  function bumpReason(reason, n = 1) {
    db.prepare(
      `INSERT INTO rejection_reasons (reason, value) VALUES (?, ?)
       ON CONFLICT(reason) DO UPDATE SET value = value + excluded.value`
    ).run(String(reason).slice(0, 200), n);
  }

  function topReasons(limit = 5) {
    return db
      .prepare('SELECT reason, value FROM rejection_reasons ORDER BY value DESC, reason ASC LIMIT ?')
      .all(limit)
      .map((r) => ({ reason: r.reason, count: r.value }));
  }

  function close() {
    db.close();
  }

  return {
    insertEvents,
    stats,
    listEvents,
    rawEvents,
    sweepRetention,
    bumpCounter,
    bumpReason,
    topReasons,
    counter,
    close,
  };
}

function pick(obj, keys) {
  const out = {};
  for (const k of keys) out[k] = obj[k];
  return out;
}

// Map a raw row to the extension's event shape. Optional fields stay absent
// (not null) when unset, mirroring how buildEvent emits them.
function rowToEvent(r) {
  const event = {
    schemaVersion: r.schema_version,
    eventId: r.event_id,
    ts: r.ts,
    site: r.site,
    app: r.app,
    type: r.type,
    action: r.action,
    classes: safeJson(r.classes, {}),
    totalIdentifiers: r.total_identifiers,
    bytes: r.bytes,
    deviceId: r.device_id,
    agentVersion: r.agent_version,
    receivedAt: r.received_at,
  };
  if (r.strong_identifiers !== null) event.strongIdentifiers = r.strong_identifiers;
  if (r.strong_classes !== null) event.strongClasses = safeJson(r.strong_classes, undefined);
  if (r.scanned_bytes !== null) event.scannedBytes = r.scanned_bytes;
  if (r.unscanned_files !== null) event.unscannedFiles = r.unscanned_files;
  if (r.related_event_id !== null) event.relatedEventId = r.related_event_id;
  if (r.submission_id !== null) event.submissionId = r.submission_id;
  if (r.subject !== null) event.subject = safeJson(r.subject, undefined);
  return event;
}

function safeJson(text, fallback) {
  try {
    return JSON.parse(text);
  } catch {
    return fallback; // classes/subject are written only from validated JSON
  }
}
