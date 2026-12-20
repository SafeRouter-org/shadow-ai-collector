#!/usr/bin/env node
/*
 * Contract-document checks — stdlib only, no YAML library.
 *
 * The OpenAPI document and the JSON envelope schema are two views of one
 * contract. This script keeps them from drifting apart:
 *
 *   1. Duplicate-key rejection. YAML loaders silently keep the LAST
 *      occurrence of a duplicated key, which once let a second top-level
 *      `components` block erase the securitySchemes definition and a
 *      second `/events` key erase the POST documentation. Any duplicate,
 *      anywhere, is a failure now.
 *   2. Cross-view agreement. Every property the OpenAPI `Event` schema
 *      names must exist in event-envelope.schema.json and agree on type
 *      and minimum; the OpenAPI required list must be a subset of the
 *      envelope's.
 *
 *   node spec/check.mjs
 *   npm run test:spec
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const errors = [];

// --- duplicate keys --------------------------------------------------------
// Line-based block-mapping scan: keys are scoped by indent (a stack per
// indent level). Flow-style `{ ... }` shorthands are skipped whole so
// their inner colons are not mistaken for keys; list items are skipped.
function* yamlLines(text) {
  for (const [i, raw] of text.split('\n').entries()) {
    if (/^\s*#/.test(raw) || raw.trim() === '') continue;
    yield { line: i + 1, indent: raw.match(/^ */)[0].length, text: raw.trimEnd() };
  }
}

function unclosedBraces(line) {
  let depth = 0, inS = false, inD = false;
  for (const ch of line) {
    if (ch === "'" && !inD) inS = !inS;
    else if (ch === '"' && !inS) inD = !inD;
    else if (!inS && !inD) {
      if (ch === '{') depth += 1;
      else if (ch === '}') depth -= 1;
    }
  }
  return depth > 0;
}

function keyOf(line) {
  // Block-mapping key: `name:` or `"name":` / `'name':` at the line start,
  // not a list item. (Flow-mapping interiors are handled by the caller,
  // which skips lines whose braces do not close on the line.)
  if (/^- /.test(line)) return null;
  const m = line.match(/^(?:"([^"]+)"|'([^']+)'|([^:#][^:]*)):(\s|$)/);
  if (!m) return null;
  return m[1] ?? m[2] ?? m[3].trim();
}

function checkDuplicates(text, file) {
  const scopes = new Map(); // indent -> Set(keys)
  for (const { line, indent, text: raw } of yamlLines(text)) {
    if (unclosedBraces(raw)) continue;
    const key = keyOf(raw);
    if (key === null) continue;
    for (const d of [...scopes.keys()]) if (d >= indent) scopes.delete(d);
    if (!scopes.has(indent)) scopes.set(indent, new Set());
    const seen = scopes.get(indent);
    if (seen.has(key)) errors.push(`${file}: duplicate key "${key}" at line ${line}`);
    seen.add(key);
  }
}

// --- cross-view agreement --------------------------------------------------
const openapiText = readFileSync(path.join(root, 'spec/openapi.yaml'), 'utf8');
checkDuplicates(openapiText, 'spec/openapi.yaml');

const envelope = JSON.parse(readFileSync(path.join(root, 'spec/event-envelope.schema.json'), 'utf8'));

// The OpenAPI Event block: pull its properties as `name -> inline schema`.
// Within the block (captured at 6-space indent), direct keys sit at 6
// spaces and property names under `properties:` at 8; anything deeper is
// a sub-schema and ignored.
const eventMatch = openapiText.match(/^    Event:\n((?:[ ]{6}.*\n?)*)/m);
if (!eventMatch) {
  errors.push('spec/openapi.yaml: the Event schema block was not found');
} else {
  const props = new Map();
  let required = [];
  let inProps = false;
  for (const { indent, text: raw } of yamlLines(eventMatch[1])) {
    const body = raw.trim();
    if (indent === 6) {
      inProps = body === 'properties:';
      const req = body.match(/^required:\s*\[([^\]]*)\]/);
      if (req) required = req[1].split(',').map((s) => s.trim());
      continue;
    }
    if (!inProps || indent !== 8) continue;
    if (unclosedBraces(body)) continue;
    const prop = body.match(/^([A-Za-z"][^:]*):(.*)$/);
    if (prop) props.set(prop[1], prop[2].trim());
  }
  if (props.size === 0) {
    errors.push('spec/openapi.yaml: the Event schema block has no properties');
  }
  for (const [name, inline] of props) {
    if (name === 'additionalProperties' || name === 'description') continue;
    const envProp = envelope.properties?.[name];
    if (envProp === undefined) {
      errors.push(`openapi Event.${name} is absent from event-envelope.schema.json`);
      continue;
    }
    // Type agreement (both sides state a type). OpenAPI writes small
    // schemas inline (`name: { type: string, ... }`) and larger ones as
    // an indented sub-block.
    const openapiType =
      (inline.match(/type:\s*([a-z]+)/) || [])[1] ||
      (() => {
        const re = new RegExp(`^ {8}${name}:\\n((?:[ ]{10}.*\\n?)*)`, 'm');
        const sub = openapiText.match(re);
        return sub ? ((sub[1].match(/^type:\s*([a-z]+)/m) || [])[1] ?? undefined) : undefined;
      })();
    if (openapiType && envProp.type && !([].concat(envProp.type).includes(openapiType))) {
      // The envelope may declare a union ("type": ["string", "null"]):
      // the OpenAPI side names the non-null member and agrees if it is
      // one of the union's members.
      errors.push(`openapi Event.${name}: type ${openapiType} disagrees with the envelope's ${JSON.stringify(envProp.type)}`);
    }
    const oaMin = Number((inline.match(/minimum:\s*(-?\d+)/) || [])[1]);
    if (!Number.isNaN(oaMin) && envProp.minimum !== undefined && oaMin !== envProp.minimum) {
      errors.push(`openapi Event.${name}: minimum ${oaMin} disagrees with the envelope's ${envProp.minimum}`);
    }
    // Nested additionalProperties agreement (2026-12-20 review, P2-4): an
    // object property may constrain its member type (classes is a map to
    // integer counts; strongClasses the same). The checker used to skip
    // additionalProperties entirely — which is exactly how a
    // number-vs-integer drift survived: the top-level type ("object")
    // agreed while the member type did not. Both sides state the member
    // type inline (`additionalProperties: { type: X, minimum: N }`).
    const envNested = envProp.additionalProperties;
    if (envNested && envNested.type) {
      // A larger property is written as an indented sub-block; its
      // additionalProperties line carries the member type.
      const block = openapiText.match(new RegExp(`^ {8}${name}:\\n((?:[ ]{10}.*\\n?)*)`, 'm'));
      const nested = block ? ((block[1].match(/^ {10}additionalProperties:.*?type:\s*([a-z]+)/m) || [])[1]) : undefined;
      if (!nested) {
        errors.push(`openapi Event.${name}: the envelope constrains additionalProperties to ${JSON.stringify([].concat(envNested.type).join('|'))} but the OpenAPI side states no member type`);
      } else if (!([].concat(envNested.type).includes(nested))) {
        errors.push(`openapi Event.${name}.additionalProperties: type ${nested} disagrees with the envelope's ${JSON.stringify(envNested.type)}`);
      } else {
        const oaNestedMin = Number((block[1].match(/^ {10}additionalProperties:.*?minimum:\s*(-?\d+)/m) || [])[1]);
        if (!Number.isNaN(oaNestedMin) && envNested.minimum !== undefined && oaNestedMin !== envNested.minimum) {
          errors.push(`openapi Event.${name}.additionalProperties: minimum ${oaNestedMin} disagrees with the envelope's ${envNested.minimum}`);
        }
      }
    }
  }
  for (const name of required) {
    if (!(envelope.required || []).includes(name)) {
      errors.push(`openapi Event requires "${name}" but the envelope schema does not`);
    }
  }
}

// The envelope itself: every required field must have a property definition.
for (const name of envelope.required || []) {
  if (envelope.properties?.[name] === undefined) {
    errors.push(`envelope schema: required "${name}" has no property definition`);
  }
}

if (errors.length) {
  for (const e of errors) console.error(`FAIL ${e}`);
  process.exit(1);
}
console.log(
  `contract documents agree: ${Object.keys(envelope.properties || {}).length} envelope properties, ` +
    `${envelope.required?.length ?? 0} required, no duplicate YAML keys`
);
