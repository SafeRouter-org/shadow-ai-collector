/*
 * Collector test suite — small, focused, all against an in-memory store on
 * an ephemeral port, with webhook delivery stubbed. Runs in well under 5s:
 * no disk I/O beyond SQLite's own, no external network, no sleeps.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createServer } from '../server.js';

// --- helpers ---------------------------------------------------------------

// Explicit options everywhere so a stray SAM_* env var in the environment
// cannot flip a test's premise (auth off, no webhooks, retention on).
async function start(overrides = {}) {
  const server = createServer({
    dbPath: ':memory:',
    token: '',
    slackUrl: '',
    teamsUrl: '',
    maxDays: 180,
    log: () => {},
    fetchImpl: async () => ({ ok: true, status: 200 }),
    ...overrides,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return { server, base: `http://127.0.0.1:${port}` };
}

function makeEvent(overrides = {}) {
  return {
    schemaVersion: 1,
    eventId: randomUUID(),
    ts: new Date().toISOString(),
    site: 'chatgpt.com',
    app: 'ChatGPT',
    type: 'paste',
    action: 'audited',
    classes: { email: 1 },
    totalIdentifiers: 1,
    bytes: 100,
    deviceId: 'device-1',
    agentVersion: '0.4.0',
    ...overrides,
  };
}

function post(base, path, body, headers = {}) {
  return fetch(base + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

function envelope(events) {
  return { schemaVersion: 1, events };
}

async function stop(server) {
  if (server) await server.stop();
}

// --- ingest ----------------------------------------------------------------

test('accepts a batch of events and reports counts', async () => {
  const { server, base } = await start();
  try {
    const res = await post(base, '/events', envelope([makeEvent(), makeEvent(), makeEvent()]));
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.deepEqual(body, { accepted: 3, duplicates: 0, invalid: 0, errors: [] });

    const stats = await (await fetch(`${base}/api/stats`)).json();
    assert.equal(stats.totals.events, 3);
  } finally {
    await stop(server);
  }
});

test('counts duplicate eventIds as duplicates, not double-stored', async () => {
  const { server, base } = await start();
  try {
    const event = makeEvent();
    const first = await (await post(base, '/events', envelope([event]))).json();
    assert.equal(first.accepted, 1);
    const second = await (await post(base, '/events', envelope([event]))).json();
    assert.deepEqual(
      { accepted: second.accepted, duplicates: second.duplicates },
      { accepted: 0, duplicates: 1 },
      'the retried batch must be recognized, not re-stored'
    );

    // Same id twice within one batch behaves the same way.
    const twin = makeEvent();
    const once = await (await post(base, '/events', envelope([twin, twin]))).json();
    assert.deepEqual({ accepted: once.accepted, duplicates: once.duplicates }, { accepted: 1, duplicates: 1 });

    const rows = await (await fetch(`${base}/api/events`)).json();
    assert.equal(rows.length, 2, 'exactly one row per distinct eventId');
  } finally {
    await stop(server);
  }
});

test('rejects invalid events with reasons and still accepts the valid ones', async () => {
  const { server, base } = await start();
  try {
    const res = await post(base, '/events', envelope([
      makeEvent(),
      makeEvent({ eventId: randomUUID(), type: 'exfiltrate' }), // bad type
      { ...makeEvent({ eventId: randomUUID() }), eventId: undefined }, // missing id
      makeEvent({ eventId: randomUUID(), classes: { pan: 'two' } }), // non-numeric count
    ]));
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.accepted, 1);
    assert.equal(body.invalid, 3);
    assert.equal(body.errors.length, 3);
    for (const e of body.errors) {
      assert.equal(typeof e.error, 'string');
      assert.ok(e.error.length > 0, 'each rejection carries a reason');
    }
    assert.ok(body.errors.some((e) => /type:/.test(e.error)));
    assert.ok(body.errors.some((e) => /eventId/.test(e.error)));
    assert.ok(body.errors.some((e) => /classes/.test(e.error)));

    const stats = await (await fetch(`${base}/api/stats`)).json();
    assert.equal(stats.totals.events, 1, 'only the valid event is stored');
    assert.equal(stats.ingest.invalidEvents, 3, 'rejections are counted, not just dropped');
  } finally {
    await stop(server);
  }
});

test('caps reported errors at 20 while counting every invalid event', async () => {
  const { server, base } = await start();
  try {
    const bad = Array.from({ length: 25 }, () => makeEvent({ type: 'nope' }));
    const body = await (await post(base, '/events', envelope(bad))).json();
    assert.equal(body.invalid, 25);
    assert.equal(body.errors.length, 20, 'reason list is capped at 20');
  } finally {
    await stop(server);
  }
});

test('tolerates a single bare event object without the envelope', async () => {
  const { server, base } = await start();
  try {
    const body = await (await post(base, '/events', makeEvent())).json();
    assert.equal(body.accepted, 1);
    const rows = await (await fetch(`${base}/api/events`)).json();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].site, 'chatgpt.com');
  } finally {
    await stop(server);
  }
});

test('rejects unparseable JSON and non-object payloads', async () => {
  const { server, base } = await start();
  try {
    assert.equal((await post(base, '/events', '{not json')).status, 400);
    assert.equal((await post(base, '/events', '[1,2,3]')).status, 400);
  } finally {
    await stop(server);
  }
});

test('rejects batches larger than 1 MB with 413', async () => {
  const { server, base } = await start();
  try {
    const res = await post(base, '/events', 'x'.repeat(1024 * 1024 + 1));
    assert.equal(res.status, 413);
  } finally {
    await stop(server);
  }
});

// --- auth ------------------------------------------------------------------

test('enforces bearer auth when a token is configured', async () => {
  const { server, base } = await start({ token: 's3cret' });
  try {
    const noHeader = await post(base, '/events', envelope([makeEvent()]));
    assert.equal(noHeader.status, 401);

    const wrong = await post(base, '/events', envelope([makeEvent()]), {
      authorization: 'Bearer wrong',
    });
    assert.equal(wrong.status, 401);

    const right = await post(base, '/events', envelope([makeEvent()]), {
      authorization: 'Bearer s3cret',
    });
    assert.equal(right.status, 200);
    assert.equal((await right.json()).accepted, 1);
  } finally {
    await stop(server);
  }
});

// --- aggregation -----------------------------------------------------------

test('aggregates stats correctly for a crafted mix', async () => {
  const { server, base } = await start();
  try {
    const now = new Date();
    const twoDaysAgo = new Date(now.getTime() - 48 * 60 * 60 * 1000);
    await post(base, '/events', envelope([
      makeEvent({ ts: now.toISOString(), action: 'audited', classes: { email: 1 }, deviceId: 'd1' }),
      makeEvent({ ts: now.toISOString(), action: 'blocked', classes: { pan: 2 }, deviceId: 'd2' }),
      makeEvent({ ts: twoDaysAgo.toISOString(), action: 'blocked', classes: { aadhaar: 3 }, deviceId: 'd1' }),
      makeEvent({
        ts: twoDaysAgo.toISOString(),
        site: 'gemini.google.com',
        action: 'audited',
        classes: { aadhaar: 2, pan: 1 },
        strongIdentifiers: 1,
        deviceId: 'd3',
      }),
    ]));

    const stats = await (await fetch(`${base}/api/stats?days=7`)).json();
    assert.deepEqual(stats.totals, { events: 4, blocked: 2, devices: 3 });
    assert.deepEqual(stats.last24h, { events: 2, blocked: 1 }, '48h-old events stay out of the 24h window');
    assert.deepEqual(stats.last7d, { events: 4, blocked: 2, devices: 3 });

    assert.deepEqual(stats.byDay, [
      { day: twoDaysAgo.toISOString().slice(0, 10), events: 2, blocked: 1 },
      { day: now.toISOString().slice(0, 10), events: 2, blocked: 1 },
    ]);

    assert.deepEqual(stats.bySite, [
      { site: 'chatgpt.com', events: 3, blocked: 2, topClass: 'aadhaar' },
      { site: 'gemini.google.com', events: 1, blocked: 0, topClass: 'aadhaar' },
    ]);

    // `strong` sums the event-level total over events containing the class:
    // only the gemini event declared strongIdentifiers.
    assert.deepEqual(stats.byClass, [
      { klass: 'aadhaar', events: 2, strong: 1 },
      { klass: 'pan', events: 2, strong: 1 },
      { klass: 'email', events: 1, strong: 0 },
    ]);
  } finally {
    await stop(server);
  }
});

test('filters /api/events by action, type and flagged', async () => {
  const { server, base } = await start();
  try {
    await post(base, '/events', envelope([
      makeEvent({ action: 'blocked' }),
      makeEvent({ type: 'exception-request', action: 'allowed', relatedEventId: 'abc' }),
      makeEvent({ action: 'audited' }),
    ]));

    const blocked = await (await fetch(`${base}/api/events?action=blocked`)).json();
    assert.equal(blocked.length, 1);
    assert.equal(blocked[0].action, 'blocked');

    const exceptions = await (await fetch(`${base}/api/events?type=exception-request`)).json();
    assert.equal(exceptions.length, 1);
    assert.equal(exceptions[0].relatedEventId, 'abc');

    const flagged = await (await fetch(`${base}/api/events?flagged=1`)).json();
    assert.deepEqual(
      flagged.map((e) => e.type).sort(),
      ['exception-request', 'paste'],
      'flagged = blocked or exception-request, newest first'
    );

    assert.equal((await fetch(`${base}/api/events?action=nope`)).status, 400);
  } finally {
    await stop(server);
  }
});

// --- exports ---------------------------------------------------------------

test('exports CSV with a header and one row per event', async () => {
  const { server, base } = await start();
  try {
    // Distinct timestamps so newest-first row order is deterministic.
    const now = Date.now();
    await post(base, '/events', envelope([
      makeEvent({ ts: new Date(now).toISOString(), classes: { aadhaar: 2, pan: 1 } }),
      makeEvent({ ts: new Date(now - 1000).toISOString(), site: 'gemini.google.com', classes: {} }),
    ]));
    const res = await fetch(`${base}/api/events.csv`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') || '', /text\/csv/);
    const csv = await res.text();
    const lines = csv.trimEnd().split('\r\n');
    assert.equal(lines.length, 3, 'header + 2 rows');
    assert.equal(
      lines[0],
      'event_id,ts,site,app,type,action,classes,total_identifiers,strong_identifiers,bytes,scanned_bytes,unscanned_files,related_event_id,device_id,agent_version,subject,received_at'
    );
    // Multi-class JSON lands in one quoted cell with doubled quotes.
    assert.ok(lines[1].includes('"{""aadhaar"":2,""pan"":1}"'), lines[1]);
    assert.ok(lines[1].includes(',chatgpt.com,'), 'site column present');
  } finally {
    await stop(server);
  }
});

test('maps events to OCSF findings with severity and epoch-ms time', async () => {
  const { server, base } = await start();
  try {
    const ts = new Date().toISOString();
    await post(base, '/events', envelope([
      makeEvent({ ts, action: 'allowed' }),
      makeEvent({ ts, action: 'blocked' }),
      makeEvent({ ts, action: 'audited' }),
      makeEvent({ ts, action: 'warned' }),
    ]));

    const findings = await (await fetch(`${base}/api/ocsf?days=30`)).json();
    assert.equal(findings.length, 4);

    for (const f of findings) {
      assert.equal(f.class_uid, 2017);
      assert.equal(f.class_name, 'Data Loss Prevention');
      assert.equal(f.activity_id, 2);
      assert.equal(f.activity_name, 'Report');
      assert.equal(f.type_uid, 201702);
      assert.equal(f.time, Date.parse(ts), 'epoch milliseconds');
      assert.equal(f.metadata.product.name, 'Shadow AI Monitor');
      assert.equal(f.metadata.product.version, '0.4.0');
      assert.match(f.metadata.uid, /^[0-9a-f-]{36}$/);
      assert.equal(f.resources[0].name, 'chatgpt.com');
    }
    const severity = (action) => findings.find((f) => f.message.startsWith(action)).severity_id;
    assert.equal(severity('Allowed'), 1);
    assert.equal(severity('Audited'), 2);
    assert.equal(severity('Warned'), 3);
    assert.equal(severity('Blocked'), 4);
    assert.equal(findings.find((f) => f.severity_id === 4).severity, 'High');
  } finally {
    await stop(server);
  }
});

// --- webhooks --------------------------------------------------------------

test('notifies webhooks only for blocked events and only when configured', async () => {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url, opts });
    return { ok: true, status: 200 };
  };

  // Without URLs configured: even a blocked batch must not call out.
  const quiet = await start({ fetchImpl });
  try {
    await post(quiet.base, '/events', envelope([makeEvent({ action: 'blocked' })]));
    assert.equal(calls.length, 0, 'no webhook configured, no call');
  } finally {
    await stop(quiet.server);
  }

  const wired = await start({
    fetchImpl,
    slackUrl: 'http://slack.example/hook',
    teamsUrl: 'http://teams.example/hook',
  });
  try {
    await post(wired.base, '/events', envelope([
      makeEvent({ action: 'allowed', site: 'docs.google.com' }),
      makeEvent({ action: 'blocked', site: 'chatgpt.com' }),
    ]));
    assert.equal(calls.length, 2, 'one call per configured webhook');
    assert.deepEqual(
      calls.map((c) => new URL(c.url).host).sort(),
      ['slack.example', 'teams.example']
    );
    const text = JSON.parse(calls[0].opts.body).text;
    assert.match(text, /1 blocked event/);
    assert.match(text, /chatgpt\.com/, 'the summary names the site');
    assert.doesNotMatch(text, /docs\.google\.com/, 'allowed events are not in a blocked alert');

    await post(wired.base, '/events', envelope([makeEvent({ action: 'audited' })]));
    assert.equal(calls.length, 2, 'allowed-only batches never alert');
  } finally {
    await stop(wired.server);
  }
});

// --- retention ---------------------------------------------------------------

test('retention sweep deletes events older than the window', async () => {
  const { server, base } = await start({ maxDays: 1 });
  try {
    const old = new Date(Date.now() - 3 * 24 * 60 * 60 * 1000).toISOString();
    await post(base, '/events', envelope([
      makeEvent({ ts: old }),
      makeEvent({ eventId: randomUUID() }),
    ]));
    let stats = await (await fetch(`${base}/api/stats`)).json();
    assert.equal(stats.totals.events, 2);

    server.sweepRetentionNow();
    stats = await (await fetch(`${base}/api/stats`)).json();
    assert.equal(stats.totals.events, 1, 'the 3-day-old event is gone');
    const rows = await (await fetch(`${base}/api/events`)).json();
    assert.equal(rows.length, 1);
    assert.notEqual(rows[0].ts, old);
  } finally {
    await stop(server);
  }
});

// --- static + misc -----------------------------------------------------------

test('serves the dashboard, health, and 404s anything else', async () => {
  const { server, base } = await start();
  try {
    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    assert.match(home.headers.get('content-type') || '', /text\/html/);
    assert.match(await home.text(), /Shadow AI Monitor/);

    const js = await fetch(`${base}/app.js`);
    assert.match(js.headers.get('content-type') || '', /text\/javascript/);
    const css = await fetch(`${base}/style.css`);
    assert.match(css.headers.get('content-type') || '', /text\/css/);

    const health = await (await fetch(`${base}/health`)).json();
    assert.deepEqual(health, { ok: true });

    assert.equal((await fetch(`${base}/nope`)).status, 404);
    assert.equal((await fetch(`${base}/../etc/passwd`)).status, 404);
    assert.equal((await fetch(`${base}/api/stats`, { method: 'POST' })).status, 405);
  } finally {
    await stop(server);
  }
});
