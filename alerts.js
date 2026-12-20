/*
 * Shadow AI Monitor collector — webhook alerts.
 *
 * When a batch contains blocked events (enforcement events only —
 * exception-request appeals carry the contested action but are excluded)
 * and a webhook is configured, POST a short human-readable summary (one
 * call per webhook per batch). The summary
 * carries counts and site names only — never event content, which the
 * events do not contain in the first place.
 *
 * Fire-and-forget by contract: the caller must not block the ingest response
 * on notification delivery. All errors are caught and returned as results,
 * so a dead webhook can never break ingestion; there is no retry here on
 * purpose — the next blocked batch re-notifies anyway, and alert fatigue
 * from retry storms is worse than a missed duplicate.
 */

/**
 * @param {object} opts
 * @param {Array<object>} opts.events newly accepted events
 * @param {Function} [opts.fetchImpl] injectable fetch (tests)
 * @param {string} [opts.slackUrl] Slack incoming-webhook URL
 * @param {string} [opts.teamsUrl] Teams incoming-webhook URL
 * @returns {Promise<Array<{target: string, ok: boolean, status?: number, error?: string}>>}
 *   resolves (never rejects) with one result per attempted webhook; [] when
 *   there was nothing to send (no blocked events or no URLs configured).
 */
export function notifyWebhooks({ events, fetchImpl, slackUrl, teamsUrl }) {
  const doFetch = fetchImpl || ((...a) => fetch(...a));
  // An exception-request carries the contested action for context; the
  // employee is appealing it, so it is not an enforcement event and must
  // not page anyone. (It stays in the event stream for review.)
  const blocked = (Array.isArray(events) ? events : [])
    .filter((e) => e && e.action === 'blocked' && e.type !== 'exception-request');
  if (blocked.length === 0) return Promise.resolve([]);

  const targets = [];
  if (slackUrl) targets.push({ name: 'slack', url: slackUrl });
  if (teamsUrl) targets.push({ name: 'teams', url: teamsUrl });
  if (targets.length === 0) return Promise.resolve([]);

  // Both Slack's incoming webhooks and Teams' connectors accept a plain
  // `text` field, which keeps one summary builder for both.
  const text = summarize(blocked);
  const body = JSON.stringify({ text });

  return Promise.allSettled(
    targets.map(async (target) => {
      try {
        const res = await doFetch(target.url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body,
        });
        return { target: target.name, ok: res.ok, status: res.status };
      } catch (err) {
        return { target: target.name, ok: false, error: String((err && err.message) || err) };
      }
    })
  ).then((settled) => settled.map((s) => s.value));
}

const MAX_LISTED = 5; // per dimension; the rest collapses into "+N more"

function summarize(blocked) {
  const sites = new Map();
  const classes = new Map();
  for (const e of blocked) {
    sites.set(e.site, (sites.get(e.site) || 0) + 1);
    for (const [k, v] of Object.entries(e.classes || {})) {
      classes.set(k, (classes.get(k) || 0) + v);
    }
  }
  const sitesPart = topList(sites);
  const classesPart = classes.size ? ` · top classes: ${topList(classes)}` : '';
  // Escape Slack's markup entities: a stray "<!channel>" in reported data
  // would otherwise ping the whole channel, and "&" could start an entity.
  // (Site and class validation already make this unlikely; defense in depth.)
  return `Shadow AI Monitor: ${blocked.length} blocked event(s) · sites: ${sitesPart}${classesPart}`
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

// Sort by count desc then name asc: deterministic, and the noisiest site
// leads. Cap the list — an alert is a prompt to look, not a report.
function topList(map) {
  const entries = [...map.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
  const shown = entries.slice(0, MAX_LISTED).map(([name, n]) => `${name} (${n})`);
  const rest = entries.length - shown.length;
  return shown.join(', ') + (rest > 0 ? `, +${rest} more` : '');
}
