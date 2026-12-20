/*
 * Shadow AI Monitor collector — best-effort OCSF v1.1 mapping.
 *
 * Maps one stored event to a "Data Loss Prevention" style finding
 * (class_uid 2017). Reference: https://schema.ocsf.io/ — the DLP class
 * schema lives at schema.ocsf.io/classes/data_loss_prevention (v1.1).
 *
 * The mapping is deliberately best-effort and deterministic:
 *   - activity_id is always 2 (Report): the extension reports enforcement
 *     decisions, it does not itself perform a DLP disposition, so there is
 *     nothing to map to "Allow"/"Deny" activities.
 *   - severity is derived from the extension's action, not from identifier
 *     volume; volume lives in `attrs` for the SIEM to threshold on.
 *   - `attrs` is a non-standard convenience object (OCSF would suggest
 *     `unmapped` or an extension schema). It keeps the per-class counts
 *     queryable without inventing a full extension schema for one field.
 *   - the website lands in `resources[].name`; OCSF has no first-class
 *     "third-party web app" resource type, and src_endpoint/dst_endpoint
 *     would misstate a browser paste as a network flow.
 *
 * Never includes content — there is none: events carry counts only.
 */

const CLASS_UID = 2017; // Data Loss Prevention
const ACTIVITY_ID = 2; // Report

// Extension action → OCSF severity_id (v1.1 numeric scale:
// 1 Informational, 2 Low, 3 Medium, 4 High; 5 Critical is reserved for
// combinations the engine does not express today).
const SEVERITY_BY_ACTION = { allowed: 1, audited: 2, warned: 3, blocked: 4 };
const SEVERITY_NAME = { 1: 'Informational', 2: 'Low', 3: 'Medium', 4: 'High' };

/**
 * @param {object} event a stored event (as returned by the store)
 * @returns {object} an OCSF-shaped finding object
 */
export function toOcsf(event) {
  const severityId = SEVERITY_BY_ACTION[event.action] ?? 1;

  // Counts render in a fixed (alphabetical) order so the same event always
  // produces byte-identical output — downstream diffing and dedupe stay sane.
  const classKeys = Object.keys(event.classes || {}).sort();
  const classDetail = classKeys.length
    ? ` (${classKeys.map((k) => `${k} ${event.classes[k]}`).join(', ')})`
    : '';
  const message = `${cap(event.action)} ${event.type} on ${event.site}: ${event.totalIdentifiers} identifier(s)${classDetail}, ${event.bytes} bytes`;

  // `ts` is stored normalized to ISO by the validator, so this is finite;
  // the guard is for hand-fed objects, not a data path.
  const time = Date.parse(event.ts);
  const finding = {
    class_uid: CLASS_UID,
    class_name: 'Data Loss Prevention',
    activity_id: ACTIVITY_ID,
    activity_name: 'Report',
    type_uid: CLASS_UID * 100 + ACTIVITY_ID,
    type_name: 'Data Loss Prevention: Report',
    severity_id: severityId,
    severity: SEVERITY_NAME[severityId],
    time: Number.isFinite(time) ? time : 0,
    message,
    metadata: {
      uid: event.eventId,
      version: '1.1.0',
      product: { name: 'Shadow AI Monitor', version: event.agentVersion },
    },
    resources: [{ name: event.site }],
    attrs: {
      event_type: event.type,
      classes: sortedClasses(event.classes),
      total_identifiers: event.totalIdentifiers,
      bytes: event.bytes,
    },
  };

  if (event.strongIdentifiers !== undefined) {
    finding.attrs.strong_identifiers = event.strongIdentifiers;
  }
  if (event.deviceId) {
    finding.device = { uid: event.deviceId };
  }
  if (event.subject) {
    finding.user = {
      ...(event.subject.user !== undefined ? { name: event.subject.user } : {}),
      ...(event.subject.email !== undefined ? { email_addr: event.subject.email } : {}),
    };
  }
  return finding;
}

function cap(s) {
  return s ? s[0].toUpperCase() + s.slice(1) : s;
}

function sortedClasses(classes) {
  const out = {};
  for (const k of Object.keys(classes || {}).sort()) out[k] = classes[k];
  return out;
}
