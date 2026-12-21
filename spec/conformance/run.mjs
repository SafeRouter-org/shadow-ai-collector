#!/usr/bin/env node
/*
 * Conformance runner — SafeRouter collector ingest contract, v1.
 *
 * Black-box: only HTTP is spoken, so it certifies any implementation
 * (Node reference, Rust stack collector, future ports) against the same
 * goldens. Stdlib only.
 *
 *   BASE_URL=http://localhost:8787 node spec/conformance/run.mjs
 *   BASE_URL=... CONFORMANCE_TOKEN=secret node spec/conformance/run.mjs
 *
 * Auth cases run only when CONFORMANCE_TOKEN is set. CI runs both modes.
 * The server under test must be started with an ingest token, or with
 * SAM_ALLOW_UNAUTHENTICATED_INGEST=true for the open-mode leg — open
 * ingest is an explicit opt-in contract, not a default (the reference
 * server refuses to start otherwise).
 * Error-body *strings* are intentionally not pinned — statuses and field
 * presence are the contract; copy is free.
 */

const BASE = (process.env.BASE_URL || '').replace(/\/+$/, '');
const TOKEN = process.env.CONFORMANCE_TOKEN || '';

if (!BASE) {
  console.error('usage: BASE_URL=http://localhost:8787 node spec/conformance/run.mjs');
  process.exit(2);
}

const AUTH = { Authorization: `Bearer ${TOKEN}` };
const HEADERS = TOKEN ? AUTH : {};

// Unique eventIds per case; the runner is safe to re-run only against a
// fresh database, which is how CI uses it.
const ev = (id) => ({
  schemaVersion: 1,
  eventId: id,
  ts: '2026-12-20T09:14:03.120Z',
  site: 'chatgpt.com',
  app: 'ChatGPT',
  type: 'paste',
  action: 'warned',
  classes: { pan: 2, email: 1 },
  totalIdentifiers: 3,
  strongIdentifiers: 3,
  bytes: 184320,
  agentVersion: '0.5.0',
});

const RESPONSE_KEYS = ['accepted', 'duplicates', 'invalid', 'storageFailed', 'errors'];

const cases = [
  {
    name: 'health reports ok',
    req: { method: 'GET', path: '/health' },
    expect: { status: 200, json: { ok: true } },
  },
  {
    name: 'GET /events is a 405 (POST only)',
    req: { method: 'GET', path: '/events' },
    expect: { status: 405, hasError: true },
  },
  {
    name: 'a valid batch is accepted',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: { schemaVersion: 1, events: [ev('conf-c3-a'), ev('conf-c3-b')] },
    },
    expect: { status: 200, json: { accepted: 2, duplicates: 0, invalid: 0, errors: [] }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'a duplicate eventId inside one batch counts once',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: { schemaVersion: 1, events: [ev('conf-c4-x'), ev('conf-c4-x')] },
    },
    expect: { status: 200, json: { accepted: 1, duplicates: 1 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'a replayed batch is entirely duplicates',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: { schemaVersion: 1, events: [ev('conf-c3-a'), ev('conf-c3-b')] },
    },
    expect: { status: 200, json: { accepted: 0, duplicates: 2 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'invalid events are rejected per event, valid ones still stored',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: {
        schemaVersion: 1,
        events: [
          ev('conf-c6-ok'),
          { ...ev('conf-c6-bad1'), eventId: '' }, // empty id
          { ...ev('conf-c6-bad2'), type: 'screenshot' }, // unknown type
        ],
      },
    },
    expect: { status: 200, json: { accepted: 1, invalid: 2 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'a bare single event is tolerated',
    req: { method: 'POST', path: '/events', headers: HEADERS, body: ev('conf-c7-bare') },
    expect: { status: 200, json: { accepted: 1 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'unknown fields are dropped, not rejected',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: { ...ev('conf-c8-unknown'), promptPreview: 'never stored', extraNested: { a: 1 } },
    },
    expect: { status: 200, json: { accepted: 1, invalid: 0 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'an unparseable ts is coerced, not rejected',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: { ...ev('conf-c9-ts'), ts: 'definitely not a date' },
    },
    expect: { status: 200, json: { accepted: 1, invalid: 0 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'a stale-but-parseable ts is kept, not dropped (clock skew)',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: { ...ev('conf-c9b-stale'), ts: '2020-01-01T00:00:00Z' },
    },
    expect: { status: 200, json: { accepted: 1, invalid: 0 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'an empty batch is a valid no-op',
    req: { method: 'POST', path: '/events', headers: HEADERS, body: { schemaVersion: 1, events: [] } },
    expect: { status: 200, json: { accepted: 0, duplicates: 0, invalid: 0, errors: [] }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'an unsupported schemaVersion is a 400',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: { schemaVersion: 2, events: [ev('conf-c10-v2')] },
    },
    expect: { status: 400, hasError: true },
  },
  {
    name: 'garbage JSON is a 400, never a 5xx',
    req: { method: 'POST', path: '/events', headers: HEADERS, body: 'not json at all' },
    expect: { status: 400, hasError: true },
  },
  {
    name: 'an oversized body is a 413',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: JSON.stringify({ schemaVersion: 1, events: [{ ...ev('conf-c12-big'), classes: { filler: 1 }, deviceId: 'x'.repeat(1_100_000) }] }),
    },
    expect: { status: 413 },
  },
  {
    name: 'a batch over the event-count cap is a 413',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: { schemaVersion: 1, events: Array.from({ length: 501 }, (_, i) => ev(`conf-cap-${i}`)) },
    },
    expect: { status: 413, hasError: true },
  },
  {
    name: 'a provided totalIdentifiers that disagrees with classes is rejected per event',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: {
        schemaVersion: 1,
        events: [
          { ...ev('conf-c13-total-ok'), classes: { aadhaar: 5 }, totalIdentifiers: 5 },
          { ...ev('conf-c13-total-bad'), classes: { aadhaar: 5 }, totalIdentifiers: 0 },
        ],
      },
    },
    expect: { status: 200, json: { accepted: 1, invalid: 1 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'fractional class counts and strong > total are rejected per event',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: {
        schemaVersion: 1,
        events: [
          { ...ev('conf-c13-frac'), classes: { pan: 1.5 }, totalIdentifiers: 1.5 },
          { ...ev('conf-c13-strong'), classes: { pan: 2 }, totalIdentifiers: 2, strongIdentifiers: 3 },
          { ...ev('conf-c13-scan'), type: 'upload', bytes: 100, scannedBytes: 200 },
        ],
      },
    },
    expect: { status: 200, json: { accepted: 0, invalid: 3 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'a valid per-class strong split (strongClasses) is accepted',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: {
        schemaVersion: 1,
        events: [
          // Split consistent with the event-level total: accepted.
          { ...ev('conf-c19-split'), classes: { pan: 2, email: 1 }, strongClasses: { pan: 1, email: 1 }, strongIdentifiers: 2 },
          // Split alone is enough: strongIdentifiers derives from it.
          { ...ev('conf-c19-derive'), classes: { aadhaar: 2 }, totalIdentifiers: 2, strongClasses: { aadhaar: 2 }, strongIdentifiers: 2 },
        ],
      },
    },
    expect: { status: 200, json: { accepted: 2, invalid: 0 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'an inconsistent per-class strong split is rejected per event',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: {
        schemaVersion: 1,
        events: [
          // Key not present in classes.
          { ...ev('conf-c19-ghost'), classes: { pan: 2 }, strongClasses: { email: 1 } },
          // Strong count above the class count.
          { ...ev('conf-c19-over'), classes: { pan: 2 }, strongClasses: { pan: 3 } },
          // Split disagrees with the event-level total.
          { ...ev('conf-c19-mismatch'), classes: { pan: 2 }, strongClasses: { pan: 1 }, strongIdentifiers: 2 },
        ],
      },
    },
    expect: { status: 200, json: { accepted: 0, invalid: 3 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'per-type semantics: appeals link, visits observe, scans ride file submissions',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: {
        schemaVersion: 1,
        events: [
          // An appeal names the event it contests; an orphan appeal cannot
          // be correlated and is rejected.
          { ...ev('conf-c20-appeal'), type: 'exception-request', action: 'blocked', relatedEventId: 'conf-c20-orig' },
          { ...ev('conf-c20-orphan'), type: 'exception-request', action: 'blocked' },
          // A visit observes navigation: no identifier counts on it, and
          // it is audit-only — 'allowed' is the only outcome a visit
          // carries (P2-8; the mirror pins the same rule).
          { ...ev('conf-c20-visit'), type: 'visit', action: 'allowed', classes: {}, totalIdentifiers: 0, strongIdentifiers: 0 },
          { ...ev('conf-c20-visitids'), type: 'visit', action: 'allowed', classes: { pan: 1 }, totalIdentifiers: 1, strongIdentifiers: 0 },
          { ...ev('conf-c20-visitaction'), type: 'visit', action: 'blocked', classes: {}, totalIdentifiers: 0, strongIdentifiers: 0 },
          // The scan fields describe the on-device file scan: valid on the
          // file-carrying types (drop, upload), drift anywhere else.
          { ...ev('conf-c20-dropscan'), type: 'drop', bytes: 500, scannedBytes: 400, unscannedFiles: 1 },
          { ...ev('conf-c20-pastescan'), scannedBytes: 50 },
        ],
      },
    },
    expect: { status: 200, json: { accepted: 3, invalid: 4 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'submissionId links one file submission and is drift elsewhere',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: {
        schemaVersion: 1,
        events: [
          // One upload may report two events (settled report + late-block
          // addendum); both carry the same submissionId, each its own
          // eventId. Collectors group by (deviceId, submissionId).
          { ...ev('conf-c21-report'), type: 'upload', action: 'audited', submissionId: '11111111-1111-4111-8111-111111111111' },
          { ...ev('conf-c21-addendum'), type: 'upload', action: 'blocked', classes: { pan: 1 }, totalIdentifiers: 1, strongIdentifiers: 0, submissionId: '11111111-1111-4111-8111-111111111111' },
          { ...ev('conf-c21-drop'), type: 'drop', action: 'allowed', classes: {}, totalIdentifiers: 0, strongIdentifiers: 0, submissionId: '22222222-2222-4222-8222-222222222222' },
          // Paste/visit are one-event submissions: the field is drift.
          { ...ev('conf-c21-paste'), submissionId: '33333333-3333-4333-8333-333333333333' },
          // Identifier discipline: empty is no id; oversize is rejected,
          // not truncated (a truncated id would split one submission in two).
          { ...ev('conf-c21-empty'), submissionId: '' },
          { ...ev('conf-c21-long'), type: 'upload', submissionId: 's'.repeat(129) },
        ],
      },
    },
    expect: { status: 200, json: { accepted: 3, invalid: 3 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'empty identity strings are rejected (mirror parity)',
    req: {
      method: 'POST', path: '/events', headers: HEADERS,
      body: {
        schemaVersion: 1,
        events: [
          { ...ev('conf-c20-emptyapp'), app: '' }, // app may be empty: falls back to site
          { ...ev('conf-c20-emptylink'), relatedEventId: '' },
          { ...ev('conf-c20-emptydev'), deviceId: '' },
        ],
      },
    },
    expect: { status: 200, json: { accepted: 1, invalid: 2 }, requireKeys: RESPONSE_KEYS },
  },
  {
    name: 'a CORS preflight is answered without auth',
    req: { method: 'OPTIONS', path: '/events' },
    expect: { status: 204, cors: true },
  },
];

if (TOKEN) {
  cases.push(
    {
      name: 'a missing token is a 401',
      req: { method: 'POST', path: '/events', body: { schemaVersion: 1, events: [ev('conf-c14-noauth')] } },
      expect: { status: 401, hasError: true },
    },
    {
      name: 'a wrong token is a 401',
      req: {
        method: 'POST', path: '/events', headers: { Authorization: 'Bearer wrong-token' },
        body: { schemaVersion: 1, events: [ev('conf-c15-wrong')] },
      },
      expect: { status: 401, hasError: true },
    },
    {
      name: 'the right token ingests',
      req: {
        method: 'POST', path: '/events', headers: AUTH,
        body: { schemaVersion: 1, events: [ev('conf-c16-auth')] },
      },
      expect: { status: 200, json: { accepted: 1 }, requireKeys: RESPONSE_KEYS },
    },
    {
      name: 'a CORS preflight does not need the token',
      req: { method: 'OPTIONS', path: '/events' },
      expect: { status: 204, cors: true },
    },
  );
}

// --- subset matching: every expected key must match; actual may carry more.
function diff(expected, actual, at = 'body') {
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual)) return `${at}: expected an array`;
    if (expected.length !== actual.length) return `${at}: expected ${expected.length} item(s), got ${actual.length}`;
    for (let i = 0; i < expected.length; i++) {
      const d = diff(expected[i], actual[i], `${at}[${i}]`);
      if (d) return d;
    }
    return null;
  }
  if (expected !== null && typeof expected === 'object') {
    if (actual === null || typeof actual !== 'object' || Array.isArray(actual)) {
      return `${at}: expected an object`;
    }
    for (const k of Object.keys(expected)) {
      const d = diff(expected[k], actual[k], `${at}.${k}`);
      if (d) return d;
    }
    return null;
  }
  return expected === actual ? null : `${at}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`;
}

let n = 0;
let failures = 0;
for (const c of cases) {
  n += 1;
  let outcome;
  try {
    const res = await fetch(BASE + c.req.path, {
      method: c.req.method,
      headers: c.req.headers,
      body: c.req.method === 'POST'
        ? (typeof c.req.body === 'string' ? c.req.body : JSON.stringify(c.req.body))
        : undefined,
    });
    let json = null;
    try { json = await res.json(); } catch { /* non-JSON or empty */ }

    const problems = [];
    if (res.status !== c.expect.status) {
      problems.push(`status: expected ${c.expect.status}, got ${res.status}${json ? ` (${JSON.stringify(json).slice(0, 200)})` : ''}`);
    }
    const expectsJson = Boolean(c.expect.json || c.expect.requireKeys);
    if (expectsJson) {
      // The acknowledgement is part of the contract: a 200 with HTML or
      // an empty body is not delivery (agents hold the batch and retry).
      const contentType = (res.headers.get('content-type') || '').toLowerCase();
      if (!contentType.includes('application/json')) {
        problems.push(`content-type: expected application/json, got "${contentType || '(missing)'}"`);
      }
      if (json === null) problems.push('expected a JSON response body');
    }
    if (c.expect.json && json !== null) {
      const d = diff(c.expect.json, json);
      if (d) problems.push(d);
    }
    if (c.expect.requireKeys && json !== null) {
      if (typeof json !== 'object' || Array.isArray(json)) {
        problems.push('expected a JSON object acknowledgement');
      } else {
        for (const k of c.expect.requireKeys) {
          if (!(k in json)) problems.push(`missing required key "${k}"`);
        }
        if (!Number.isInteger(json.accepted) || json.accepted < 0) {
          problems.push('acknowledgement accepted must be a non-negative integer');
        }
      }
    }
    if (c.expect.hasError && json !== null && !json.error) {
      problems.push('expected an "error" field in the body');
    }
    if (c.expect.cors) {
      if (!res.headers.get('access-control-allow-origin')) {
        problems.push('missing access-control-allow-origin on the preflight response');
      }
      const allow = (res.headers.get('access-control-allow-headers') || '').toLowerCase();
      if (!allow.includes('authorization')) problems.push('access-control-allow-headers must include authorization');
      if (!allow.includes('content-type')) problems.push('access-control-allow-headers must include content-type');
    }
    outcome = problems.length ? problems.join('; ') : null;
  } catch (err) {
    outcome = `request failed: ${err?.cause?.code || err?.message || err}`;
  }
  if (outcome) {
    failures += 1;
    console.log(`not ok ${n} - ${c.name}\n  ${outcome}`);
  } else {
    console.log(`ok ${n} - ${c.name}`);
  }
}

console.log(`# ${n - failures}/${n} conformance checks passed${TOKEN ? ' (auth mode)' : ' (open mode)'}`);
process.exit(failures ? 1 : 0);
