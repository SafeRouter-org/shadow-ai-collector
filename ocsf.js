/*
 * Shadow AI Monitor collector — best-effort OCSF v1.1 mapping.
 *
 * Maps one stored event to a "Data Security Finding" (class_uid 2006,
 * category 2 Findings). Reference: https://schema.ocsf.io/ — the class
 * lives at schema.ocsf.io/classes/data_security_finding (verified against
 * OCSF 1.6.0 and the live schema.ocsf.io API). Class 2017 "Data Loss
 * Prevention" was the wrong class: a SIEM parses what the schema defines,
 * not what we meant.
 *
 * The mapping is deliberately best-effort and deterministic:
 *   - activity_id is always 1 (Create): each stored event becomes one new,
 *     immutable finding — the extension reports enforcement decisions, it
 *     does not update or close findings. ("Report" was activity 2 of the
 *     wrong class.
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

const CLASS_UID = 2006; // Data Security Finding
const CATEGORY_UID = 2; // Findings
const CATEGORY_NAME = 'Findings';
const CLASS_NAME = 'Data Security Finding';
const ACTIVITY_ID = 1; // Create
const ACTIVITY_NAME = 'Create';
const TYPE_UID = CLASS_UID * 100 + ACTIVITY_ID; // 200601
const TYPE_NAME = `${CLASS_NAME}: ${ACTIVITY_NAME}`;
const OCSF_VERSION = '1.6.0';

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
  // An exception-request is an employee appeal, not an enforcement
  // decision: it carries the contested action for context only. Exporting
  // it at finding severity would turn every appeal into a High finding in
  // the SIEM; it stays in the export as an informational review-trail item.
  const severityId = event.type === 'exception-request'
    ? 1
    : (SEVERITY_BY_ACTION[event.action] ?? 1);

  // Counts render in a fixed (alphabetical) order so the same event always
  // produces byte-identical output — downstream diffing and dedupe stay sane.
  const classKeys = Object.keys(event.classes || {}).sort();
  const classDetail = classKeys.length
    ? ` (${classKeys.map((k) => `${k} ${event.classes[k]}`).join(', ')})`
    : '';
  const title = `${cap(event.action)} ${event.type} on ${event.site}`;
  const message = `${title}: ${event.totalIdentifiers} identifier(s)${classDetail}, ${event.bytes} bytes`;

  // `ts` is stored normalized to ISO by the validator, so this is finite;
  // the guard is for hand-fed objects, not a data path.
  const time = Date.parse(event.ts);
  const finding = {
    class_uid: CLASS_UID,
    class_name: CLASS_NAME,
    category_uid: CATEGORY_UID,
    category_name: CATEGORY_NAME,
    activity_id: ACTIVITY_ID,
    activity_name: ACTIVITY_NAME,
    type_uid: TYPE_UID,
    type_name: TYPE_NAME,
    severity_id: severityId,
    severity: SEVERITY_NAME[severityId],
    time: Number.isFinite(time) ? time : 0,
    message,
    finding_info: { uid: event.eventId, title },
    metadata: {
      uid: event.eventId,
      version: OCSF_VERSION,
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
  if (event.strongClasses !== undefined) {
    finding.attrs.strong_classes = sortedClasses(event.strongClasses);
  }
  if (event.deviceId) {
    // type_id is required whenever a device object is present. The pinned
    // v1.6.0 dictionary enumerates only 0 Unknown / 99 Other, so the
    // specific value rides the `type` string: the extension runs in a
    // browser.
    finding.device = { uid: event.deviceId, type_id: 99, type: 'browser' };
  }
  if (event.subject && (event.subject.user !== undefined || event.subject.email !== undefined)) {
    // The Data Security Finding class has no top-level `user` attribute;
    // its `actor` object is where the schema puts the person implicated
    // ("the actor which accessed classified or sensitive data").
    const user = {};
    if (event.subject.user !== undefined) user.name = event.subject.user;
    if (event.subject.email !== undefined) user.email_addr = event.subject.email;
    finding.actor = { user };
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
