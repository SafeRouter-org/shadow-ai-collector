/*
 * Shadow AI Monitor collector — HTTP service.
 *
 * The smallest thing that makes the extension's metadata events actionable:
 * one ingest endpoint, a few aggregate/read endpoints, a dashboard. Node's
 * built-in http and sqlite modules only — no runtime dependencies — because
 * this is meant to be auditable in one sitting and deployable air-gapped.
 *
 * Concurrency model: one Node process, one SQLite database, synchronous
 * queries. At small-firm scale (tens of browsers, minute-scale batches) that
 * is comfortably fast and removes every locking question. If this ever needs
 * to scale horizontally, the answer is a real queue + warehouse, not clever
 * hacks here.
 */

import http from 'node:http';
import fs from 'node:fs/promises';
import { timingSafeEqual } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { openStore } from './store.js';
import { validateEvent, ACTIONS, EVENT_TYPES } from './validate.js';
import { notifyWebhooks } from './alerts.js';
import { toOcsf } from './ocsf.js';

// Batches are ≤20 events of well under a KB each; 1 MB is a generous ceiling
// that still bounds memory against a hostile client.
const MAX_BODY_BYTES = 1024 * 1024;
const MAX_ERRORS_REPORTED = 20; // per response; `invalid` counts them all
const EVENTS_CAP = 500;
const CSV_CAP = 10000;
const OCSF_CAP = 1000;
const RETENTION_INTERVAL_MS = 6 * 60 * 60 * 1000; // sweep every 6 hours
const DEFAULT_PORT = 8787;

const PUBLIC_FILES = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/app.js': { file: 'app.js', type: 'text/javascript; charset=utf-8' },
  '/style.css': { file: 'style.css', type: 'text/css; charset=utf-8' },
};

const DEFAULT_PUBLIC_DIR = fileURLToPath(new URL('./public/', import.meta.url));

const CSV_COLUMNS = [
  'event_id', 'ts', 'site', 'app', 'type', 'action', 'classes',
  'total_identifiers', 'strong_identifiers', 'bytes', 'scanned_bytes',
  'unscanned_files', 'related_event_id', 'device_id', 'agent_version',
  'subject', 'received_at',
];

/**
 * Create the collector HTTP server (not yet listening).
 *
 * @param {object} [opts]
 * @param {string}   [opts.token]     bearer token; falls back to SAM_TOKEN. Unset ⇒ auth disabled.
 * @param {string}   [opts.dbPath]    SQLite file path or ':memory:'; falls back to SAM_DB.
 * @param {number}   [opts.maxDays]   retention window in days; falls back to SAM_MAX_DAYS (default 180, 0 disables).
 * @param {string}   [opts.slackUrl]  falls back to SAM_SLACK_WEBHOOK.
 * @param {string}   [opts.teamsUrl]  falls back to SAM_TEAMS_WEBHOOK.
 * @param {Function} [opts.fetchImpl] injectable fetch for webhook alerts (tests).
 * @param {string}   [opts.publicDir] dashboard assets (tests).
 * @param {Function} [opts.log]       logger (tests silence this).
 */
export function createServer(opts = {}) {
  const token = opt(opts.token, process.env.SAM_TOKEN, '');
  const dbPath = opt(opts.dbPath, process.env.SAM_DB, './collector.db');
  const maxDays = intOr(opt(opts.maxDays, process.env.SAM_MAX_DAYS, 180), 180);
  const slackUrl = opt(opts.slackUrl, process.env.SAM_SLACK_WEBHOOK, '');
  const teamsUrl = opt(opts.teamsUrl, process.env.SAM_TEAMS_WEBHOOK, '');
  const fetchImpl = opts.fetchImpl || ((...a) => fetch(...a));
  const publicDir = opts.publicDir || DEFAULT_PUBLIC_DIR;
  const log = opts.log || ((...a) => console.log('[collector]', ...a));

  const store = openStore(dbPath);

  if (!token) {
    // One startup warning, not per-request noise: the deployment is open
    // until this is set, and that fact should be visible in the logs.
    log('auth disabled: set SAM_TOKEN');
  }
  log(`db: ${dbPath}`);

  // --- retention -----------------------------------------------------------
  const sweep = () => {
    try {
      const removed = store.sweepRetention(maxDays);
      if (removed > 0) log(`retention: removed ${removed} event(s) older than ${maxDays}d`);
    } catch (err) {
      log('retention sweep failed:', err?.message || err);
    }
  };
  let retentionTimer = null;
  if (maxDays > 0) {
    sweep(); // a restart must not wait six hours to reclaim old rows
    retentionTimer = setInterval(sweep, RETENTION_INTERVAL_MS);
    // Never hold the process open just for the next sweep.
    retentionTimer.unref();
  } else {
    log('retention disabled (maxDays <= 0)');
  }

  // --- plumbing ------------------------------------------------------------
  function sendJson(res, status, obj) {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(body),
    });
    res.end(body);
  }

  function readBody(req, maxBytes) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      let settled = false;
      req.on('data', (chunk) => {
        if (settled) return;
        size += chunk.length;
        if (size > maxBytes) {
          settled = true;
          req.pause(); // stop buffering; the handler decides what to send
          const err = new Error('payload too large');
          err.statusCode = 413;
          reject(err);
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        if (!settled) {
          settled = true;
          resolve(Buffer.concat(chunks).toString('utf8'));
        }
      });
      req.on('error', (err) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      });
    });
  }

  // Constant-time compare so a wrong token costs the same as a nearly-right
  // one. Length mismatch short-circuits; that leaks length, not secrets.
  function authorized(req) {
    if (!token) return true;
    const m = /^bearer\s+(.+)$/i.exec((req.headers.authorization || '').trim());
    if (!m) return false;
    const given = Buffer.from(m[1]);
    const expected = Buffer.from(token);
    return given.length === expected.length && timingSafeEqual(given, expected);
  }

  // --- routes --------------------------------------------------------------
  async function handleIngest(req, res) {
    if (!authorized(req)) {
      store.bumpCounter('rejected_batches');
      return sendJson(res, 401, { error: 'unauthorized' });
    }

    let raw;
    try {
      raw = await readBody(req, MAX_BODY_BYTES);
    } catch (err) {
      if (err.statusCode === 413) {
        res.writeHead(413, { 'content-type': 'application/json; charset=utf-8', connection: 'close' });
        res.end(JSON.stringify({ error: 'batch exceeds 1 MB' }), () => req.destroy());
        return;
      }
      throw err;
    }

    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      store.bumpCounter('rejected_batches');
      return sendJson(res, 400, { error: 'invalid JSON' });
    }

    // The extension posts { schemaVersion, events }; a bare single event is
    // tolerated because hand-rolled reporters (curl, cron scripts) get this
    // wrong constantly and there is no reason to make them read docs.
    let events;
    if (Array.isArray(parsed?.events)) {
      if (rejectedSchema(parsed)) return sendJson(res, 400, { error: 'unsupported schemaVersion' });
      events = parsed.events;
    } else if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      if (rejectedSchema(parsed)) return sendJson(res, 400, { error: 'unsupported schemaVersion' });
      events = [parsed];
    } else {
      store.bumpCounter('rejected_batches');
      return sendJson(res, 400, { error: 'expected {schemaVersion, events: [...]} or a single event object' });
    }

    const now = new Date();
    const valid = [];
    const errors = []; // { eventId, error }, capped in the response
    let invalid = 0;
    for (const candidate of events) {
      const v = validateEvent(candidate, now);
      if (v.ok) {
        valid.push(v.event);
      } else {
        invalid += 1;
        if (errors.length < MAX_ERRORS_REPORTED) {
          errors.push({ eventId: candidate?.eventId ?? null, error: v.errors.join('; ') });
        }
      }
    }

    const stored = store.insertEvents(valid);
    if (stored.errors.length > 0) {
      invalid += stored.errors.length;
      for (const e of stored.errors) {
        if (errors.length < MAX_ERRORS_REPORTED) errors.push(e);
      }
    }
    if (invalid > 0) store.bumpCounter('invalid_events', invalid);

    // Notify before responding so the 200 means "accepted and handed off";
    // notifyWebhooks never throws and the caller does not await it.
    if (stored.acceptedEvents.length > 0) {
      notifyWebhooks({ events: stored.acceptedEvents, fetchImpl, slackUrl, teamsUrl });
    }

    return sendJson(res, 200, {
      accepted: stored.accepted,
      duplicates: stored.duplicates,
      invalid,
      errors: errors.slice(0, MAX_ERRORS_REPORTED),
    });
  }

  function rejectedSchema(obj) {
    return obj.schemaVersion !== undefined && obj.schemaVersion !== 1;
  }

  function handleApi(url, res) {
    const p = url.pathname;
    if (p === '/api/stats') {
      const days = clampInt(url.searchParams.get('days'), 30, 1, 365);
      return sendJson(res, 200, store.stats(days));
    }
    if (p === '/api/events') {
      const limit = clampInt(url.searchParams.get('limit'), 50, 1, EVENTS_CAP);
      const action = url.searchParams.get('action') || undefined;
      const type = url.searchParams.get('type') || undefined;
      // Unknown enum values are a client bug; fail loudly rather than
      // silently returning an unfiltered list that looks like data.
      if (action && !ACTIONS.includes(action)) return sendJson(res, 400, { error: `unknown action: ${action}` });
      if (type && !EVENT_TYPES.includes(type)) return sendJson(res, 400, { error: `unknown type: ${type}` });
      const flagged = url.searchParams.get('flagged') === '1';
      return sendJson(res, 200, store.listEvents({ limit, action, type, flagged }));
    }
    if (p === '/api/events.csv') {
      return sendCsv(res, store.rawEvents(CSV_CAP));
    }
    if (p === '/api/ocsf') {
      const days = clampInt(url.searchParams.get('days'), 30, 1, 365);
      const events = store.listEvents({ limit: OCSF_CAP });
      // listEvents already orders newest-first and caps; filter to the
      // window in JS — the cap keeps the scan bounded regardless.
      const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
      return sendJson(res, 200, events.filter((e) => e.ts >= since).map(toOcsf));
    }
    return sendJson(res, 404, { error: 'not found' });
  }

  function sendCsv(res, rows) {
    const lines = [CSV_COLUMNS.join(',')];
    for (const r of rows) {
      // Raw rows carry the stored JSON text for classes/subject; it goes
      // into one (quoted) cell verbatim.
      lines.push(CSV_COLUMNS.map((col) => csvEscape(r[col])).join(','));
    }
    // RFC 4180 line endings; Excel and LibreOffice both cope fine.
    const body = lines.join('\r\n') + '\r\n';
    res.writeHead(200, {
      'content-type': 'text/csv; charset=utf-8',
      'content-disposition': 'attachment; filename="events.csv"',
    });
    res.end(body);
  }

  function csvEscape(v) {
    if (v === null || v === undefined) return '';
    const s = String(v);
    return /[",\r\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
  }

  async function handleStatic(pathname, req, res) {
    const entry = PUBLIC_FILES[pathname];
    if (!entry) return sendJson(res, 404, { error: 'not found' });
    // The whitelist is exactly three literal filenames, so there is no
    // traversal surface to worry about.
    try {
      const body = await fs.readFile(`${publicDir}${entry.file}`);
      res.writeHead(200, {
        'content-type': entry.type,
        'content-length': body.length,
        'cache-control': 'no-cache', // tiny files; always fresh beats stale dashboards
      });
      res.end(body);
    } catch {
      sendJson(res, 404, { error: `missing dashboard asset: ${entry.file}` });
    }
  }

  async function route(req, res) {
    const url = new URL(req.url, 'http://localhost'); // base is irrelevant; only pathname/search matter
    const p = url.pathname;

    if (p === '/events') {
      if (req.method !== 'POST') return sendJson(res, 405, { error: 'POST only' });
      return handleIngest(req, res);
    }
    if (p === '/health') {
      if (req.method !== 'GET') return sendJson(res, 405, { error: 'GET only' });
      return sendJson(res, 200, { ok: true });
    }
    if (p.startsWith('/api/')) {
      if (req.method !== 'GET') return sendJson(res, 405, { error: 'GET only' });
      return handleApi(url, res);
    }
    if (req.method === 'GET') return handleStatic(p, req, res);
    return sendJson(res, 404, { error: 'not found' });
  }

  const server = http.createServer((req, res) => {
    route(req, res).catch((err) => {
      log('request failed:', err?.message || err);
      if (!res.headersSent) sendJson(res, 500, { error: 'internal error' });
      else res.destroy();
    });
  });

  // --- lifecycle hooks (tests + graceful shutdown) -------------------------
  server.store = store;
  server.sweepRetentionNow = sweep;
  server.stop = async () => {
    if (retentionTimer) clearInterval(retentionTimer);
    // Drop keep-alive sockets (undici pools them) so close() can finish.
    server.closeAllConnections?.();
    await new Promise((resolve) => {
      if (server.listening) server.close(resolve);
      else resolve();
    });
    store.close();
  };

  return server;
}

// Auto-start when run directly (`node server.js`); importing for tests or
// embedding does not bind a port.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = intOr(process.env.SAM_PORT, DEFAULT_PORT);
  const server = createServer();
  server.listen(port, () => {
    console.log(`[collector] listening on http://0.0.0.0:${port}`);
  });
  const shutdown = async (signal) => {
    console.log(`[collector] ${signal}, shutting down`);
    await server.stop();
    process.exit(0);
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

function opt(given, envValue, fallback) {
  if (given !== undefined) return given;
  if (envValue !== undefined && envValue !== '') return envValue;
  return fallback;
}

function intOr(v, fallback) {
  const n = Number(v);
  return Number.isFinite(n) ? Math.trunc(n) : fallback;
}

function clampInt(v, fallback, min, max) {
  // `Number(null)` is 0, not NaN — an absent param must fall back, not
  // clamp to the minimum.
  if (v === null || v === undefined || v === '') return fallback;
  const n = Number(v);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(n)));
}
