/*
 * OCSF interop validation (1c-14): the findings `toOcsf()` emits are
 * checked structurally against the PINNED OCSF 1.6.0 schema in
 * `spec/ocsf/` — the class chain (data_security_finding → finding →
 * base_event), the attribute dictionary, the categories, and the
 * referenced objects. No network at test time; the fixtures are
 * committed (provenance in spec/ocsf/README.md).
 *
 * What is validated, per emitted finding:
 *   - every top-level attribute except `attrs` exists in the pinned
 *     class chain (`attrs` is the one documented non-standard escape —
 *     see ocsf.js and spec/ocsf/README.md);
 *   - every required attribute of the chain is present;
 *   - enum attributes carry a defined value and their string sibling
 *     matches the pinned caption (activity_id/activity_name,
 *     category_uid/category_name, class_uid/class_name,
 *     severity_id/severity);
 *   - type_uid is class_uid*100 + activity_id and type_name is the
 *     pinned "Class: Activity" pair;
 *   - attribute value types match the dictionary's data types
 *     (string_t → string, integer_t/long_t/timestamp_t → integer,
 *     boolean_t → boolean, object types → validated against the pinned
 *     object definition: required sub-attributes present, unknown
 *     sub-attributes rejected, scalar types checked).
 *
 * The zero-dependency policy rules out a full JSON-Schema engine; this
 * validator is hand-rolled and driven entirely by the pinned files, so
 * re-pinning a newer OCSF version re-derives every expectation.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { toOcsf } from '../ocsf.js';

const OCSF_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'spec', 'ocsf');
const readJson = (rel) => JSON.parse(fs.readFileSync(path.join(OCSF_DIR, rel), 'utf8'));

const dictionary = readJson('dictionary.json');
const dictAttr = dictionary.attributes;
const dataTypes = dictionary.types.attributes;
const categories = readJson('categories.json').attributes;
const pinnedVersion = readJson('version.json').version;

// The class chain, base first so the most-derived definition wins.
const CLASS_CHAIN = ['events/base_event.json', 'events/findings/finding.json', 'events/findings/data_security_finding.json'];

function mergeAttr(fromClass, fromDict) {
  const merged = { ...fromDict, ...fromClass };
  // The class file's enum is authoritative when it defines one (e.g.
  // activity_id's class-specific values); otherwise the dictionary's.
  if (fromClass?.enum) merged.enum = fromClass.enum;
  else if (fromDict?.enum) merged.enum = fromDict.enum;
  return merged;
}

function classAttributes() {
  const effective = {};
  for (const file of CLASS_CHAIN) {
    const cls = readJson(file);
    for (const [name, def] of Object.entries(cls.attributes ?? {})) {
      if (name === '$include' || def === null) continue; // profile includes, not attributes
      const merged = mergeAttr(typeof def === 'object' && !Array.isArray(def) ? def : {}, dictAttr[name] ?? {});
      // class_uid/category_uid carry schema-level identities, not per-file
      // enums: the raw base_event enum only lists 0 (Base Event /
      // Uncategorized) and schema.ocsf.io derives the rest. The pinned
      // identity checks live in validateFinding (class file uid/caption,
      // categories.json), so the generic enum path must not see these.
      if (name === 'class_uid' || name === 'category_uid') delete merged.enum;
      effective[name] = merged;
    }
  }
  return effective;
}

const CLASS_ATTRS = classAttributes();

// Object types: attribute type name → pinned object definition file.
const OBJECT_FILES = {
  finding_info: 'objects/finding.json',
  metadata: 'objects/metadata.json',
  product: 'objects/product.json',
  resource_details: 'objects/resource_details.json',
  device: 'objects/device.json',
  user: 'objects/user.json',
  actor: 'objects/actor.json',
};

function objectAttrs(type) {
  const file = OBJECT_FILES[type];
  assert.ok(file, `no pinned object file for type ${type}`);
  const obj = readJson(file);
  const attrs = {};
  for (const [name, def] of Object.entries(obj.attributes ?? {})) {
    if (name === '$include' || def === null) continue;
    if (typeof def !== 'object' || Array.isArray(def)) continue; // profile includes / unusual entries
    attrs[name] = mergeAttr(def, dictAttr[name] ?? {});
  }
  return attrs;
}

function checkScalar(value, ocsfType, where, problems) {
  const def = dataTypes[ocsfType];
  assert.ok(def, `pinned dictionary lacks data type ${ocsfType}`);
  const underlying = def.type ?? ocsfType; // timestamp_t derives from long_t
  switch (underlying) {
    case 'string_t':
    case 'email_t':
    case 'hostname_t':
    case 'uuid_t':
    case 'url_t':
    case 'username_t':
    case 'file_name_t':
    case 'file_path_t':
    case 'ip_t':
    case 'mac_t':
    case 'subnet_t':
    case 'port_t':
    case 'process_name_t':
      if (typeof value !== 'string') problems.push(`${where}: expected a string (${ocsfType}), got ${typeof value}`);
      return;
    case 'integer_t':
    case 'long_t':
      if (!Number.isInteger(value)) problems.push(`${where}: expected an integer (${ocsfType}), got ${JSON.stringify(value)}`);
      return;
    case 'boolean_t':
      if (typeof value !== 'boolean') problems.push(`${where}: expected a boolean, got ${typeof value}`);
      return;
    case 'datetime_t':
      if (typeof value !== 'string') problems.push(`${where}: expected a datetime string, got ${typeof value}`);
      return;
    default:
      problems.push(`${where}: unpinned data type ${ocsfType} — extend the validator when this type is emitted`);
  }
}

function checkObject(value, type, where, problems, depth = 0) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    problems.push(`${where}: expected an object (${type})`);
    return;
  }
  if (depth > 3) return; // pinned defs are shallow; bound recursion anyway
  const attrs = objectAttrs(type);
  for (const [key, sub] of Object.entries(value)) {
    const def = attrs[key];
    if (!def) {
      problems.push(`${where}.${key}: not in the pinned ${type} object`);
      continue;
    }
    checkValue(sub, def, `${where}.${key}`, problems, depth + 1);
  }
  // Required sub-attributes of the pinned object.
  for (const [name, def] of Object.entries(attrs)) {
    if (def.requirement === 'required' && value[name] === undefined) {
      problems.push(`${where}: missing required ${type}.${name}`);
    }
  }
}

function checkValue(value, def, where, problems, depth = 0) {
  const type = def.type ?? 'string_t';
  if (def.enum !== undefined) {
    if (typeof value !== 'number' || !(String(value) in def.enum)) {
      problems.push(`${where}: value ${JSON.stringify(value)} is not in the pinned enum`);
      return;
    }
    return;
  }
  if (OBJECT_FILES[type]) {
    if (Array.isArray(value)) {
      value.forEach((item, i) => checkObject(item, type, `${where}[${i}]`, problems, depth));
    } else {
      checkObject(value, type, where, problems, depth);
    }
    return;
  }
  checkScalar(value, type, where, problems);
}

function validateFinding(finding) {
  const problems = [];
  for (const [key, value] of Object.entries(finding)) {
    if (key === 'attrs') continue; // the one documented non-standard escape
    const def = CLASS_ATTRS[key];
    if (!def) {
      problems.push(`${key}: not in the pinned ${CLASS_CHAIN.join('/')} chain`);
      continue;
    }
    checkValue(value, def, key, problems);
  }
  for (const [name, def] of Object.entries(CLASS_ATTRS)) {
    if (def.requirement === 'required' && finding[name] === undefined) {
      problems.push(`missing required attribute ${name}`);
    }
  }
  // String siblings of enum attributes must equal the pinned captions.
  const siblings = [
    ['activity_id', 'activity_name'],
    ['severity_id', 'severity'],
  ];
  for (const [idKey, nameKey] of siblings) {
    const enumDef = CLASS_ATTRS[idKey].enum ?? dictAttr[idKey]?.enum;
    const idValue = finding[idKey];
    if (enumDef && idValue !== undefined) {
      const entry = enumDef[String(idValue)];
      if (!entry) problems.push(`${idKey}: ${idValue} not in the pinned enum`);
      else if (finding[nameKey] !== undefined && finding[nameKey] !== entry.caption) {
        problems.push(`${nameKey}: "${finding[nameKey]}" does not match the pinned caption "${entry.caption}"`);
      }
    }
  }
  // class_uid composes from the pinned files: category_uid * 1000 + the
  // class's own uid (findings=2, data_security_finding uid=6 → 2006).
  const classFile = readJson('events/findings/data_security_finding.json');
  const catEntry = Object.values(categories).find((c) => c.caption === 'Findings');
  const expectedClassUid = catEntry.uid * 1000 + classFile.uid;
  if (finding.class_uid !== expectedClassUid) {
    problems.push(`class_uid: ${finding.class_uid} is not the pinned composition ${expectedClassUid}`);
  }
  if (finding.class_name !== classFile.caption) {
    problems.push(`class_name: "${finding.class_name}" != pinned caption "${classFile.caption}"`);
  }
  // category_uid's enum lives in categories.json (keyed by name).
  const cat = finding.category_uid;
  if (cat !== undefined) {
    const entry = Object.values(categories).find((c) => c.uid === cat);
    if (!entry) problems.push(`category_uid: ${cat} is not a pinned category`);
    else if (finding.category_name !== entry.caption) {
      problems.push(`category_name: "${finding.category_name}" does not match the pinned caption "${entry.caption}"`);
    }
  }
  // type_uid is class_uid*100 + activity_id, and type_name is "Class: Activity".
  if (finding.type_uid !== finding.class_uid * 100 + finding.activity_id) {
    problems.push(`type_uid: ${finding.type_uid} is not class_uid*100 + activity_id`);
  }
  if (finding.type_name !== `${finding.class_name}: ${finding.activity_name}`) {
    problems.push(`type_name: "${finding.type_name}" is not "Class: Activity"`);
  }
  // metadata.version must name the pinned schema version.
  if (finding.metadata?.version !== pinnedVersion) {
    problems.push(`metadata.version: ${finding.metadata?.version} != pinned ${pinnedVersion}`);
  }
  return problems;
}

// Representative events covering every branch of the mapper.
const EVENTS = [
  { eventId: 'ocsf-plain', type: 'paste', action: 'warned', site: 'chatgpt.com', app: 'ChatGPT', classes: { pan: 2, email: 1 }, totalIdentifiers: 3, strongIdentifiers: 2, strongClasses: { pan: 2 }, bytes: 1024, deviceId: 'device-1', agentVersion: '0.6.0', ts: '2026-12-20T09:14:03.120Z' },
  { eventId: 'ocsf-appeal', type: 'exception-request', action: 'blocked', site: 'chatgpt.com', classes: {}, totalIdentifiers: 0, bytes: 0, agentVersion: '0.6.0', ts: '2026-12-20T09:14:03.120Z' },
  { eventId: 'ocsf-upload', type: 'upload', action: 'audited', site: 'docs.google.com', classes: {}, totalIdentifiers: 0, bytes: 5000, scannedBytes: 4000, unscannedFiles: 1, agentVersion: '0.6.0', ts: '2026-12-20T09:14:03.120Z' },
  { eventId: 'ocsf-subject', type: 'paste', action: 'blocked', site: 'chatgpt.com', classes: { aadhaar: 1 }, totalIdentifiers: 1, bytes: 32, subject: { user: 'R. Rao', email: 'r.rao@example.com' }, agentVersion: '0.6.0', ts: '2026-12-20T09:14:03.120Z' },
];

test('every emitted finding validates against the pinned OCSF 1.6.0 schema', () => {
  for (const event of EVENTS) {
    const problems = validateFinding(toOcsf(event));
    assert.deepEqual(problems, [], `findings for ${event.eventId}: ${problems.join('; ')}`);
  }
});

test("attrs is the only non-standard attribute, and its keys stay the documented escape", () => {
  const allowedAttrKeys = new Set([
    'event_type', 'classes', 'total_identifiers', 'bytes', 'strong_identifiers', 'strong_classes',
  ]);
  for (const event of EVENTS) {
    const finding = toOcsf(event);
    const nonStandard = Object.keys(finding).filter((k) => !(k in CLASS_ATTRS));
    assert.deepEqual(nonStandard, ['attrs'], `non-standard keys: ${nonStandard}`);
    for (const key of Object.keys(finding.attrs)) {
      assert.ok(allowedAttrKeys.has(key), `attrs.${key} is not a documented escape key`);
    }
  }
});

test('the class chain pins the mapper’s fixed choices', () => {
  const finding = toOcsf(EVENTS[0]);
  assert.equal(finding.class_uid, 2006);
  assert.equal(finding.category_uid, 2);
  assert.equal(finding.activity_id, 1);
  // severity_id comes from the action mapping and stays inside the pinned enum.
  const severityEnum = dictAttr.severity_id.enum;
  for (const action of ['allowed', 'audited', 'warned', 'blocked']) {
    const sev = toOcsf({ ...EVENTS[0], action }).severity_id;
    assert.ok(String(sev) in severityEnum, `severity_id ${sev} for ${action} is in the pinned enum`);
  }
  // The exception-request branch: informational, not the contested action's severity.
  assert.equal(toOcsf(EVENTS[1]).severity_id, 1);
});
