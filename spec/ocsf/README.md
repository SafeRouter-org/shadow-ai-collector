# Pinned OCSF schema (v1.6.0)

Fixtures for `test/ocsf.test.mjs` (1c-14): the OCSF interop validation
runs against these committed files, never the network, so CI is
deterministic and a schema change is a reviewed diff.

## Provenance

All files fetched verbatim from `ocsf/ocsf-schema` at tag **`v1.6.0`**
(https://github.com/ocsf/ocsf-schema/tree/v1.6.0) — the version
`ocsf.js` targets (`metadata.version: "1.6.0"`, `version.json` pins it):

```
dictionary.json                              # attribute dictionary (types + enums)
categories.json                              # category identities (findings = 2)
version.json                                 # schema version marker
events/base_event.json                       # class chain root
events/findings/finding.json                 # class chain middle
events/findings/data_security_finding.json   # the emitted class (2006)
objects/finding.json                         # finding_info
objects/metadata.json                        # metadata
objects/product.json                         # metadata.product
objects/resource_details.json                # resources[]
objects/device.json                          # device
objects/user.json                            # actor.user
objects/actor.json                           # actor
```

Nothing was edited; `objects/resource_details.json` is the correct name
for the `resources[]` item type (`objects/resource.json` does not exist
upstream).

## What the validator checks (and what it cannot)

Checked per emitted finding: required attributes of the class chain;
every attribute exists in the chain except exactly one documented
non-standard escape (`attrs`); enum values and their string siblings
(activity_id/activity_name, severity_id/severity); `class_uid` composed
from the pinned category and class identities; `type_uid` arithmetic and
the `type_name` "Class: Activity" form; value types from the
dictionary's data types; referenced objects' sub-structure (required
sub-attributes present, unknown sub-attributes rejected, scalar types
checked).

Not checked (and why): profiles (the collector applies none), the
full JSON-Schema semantics of the metaschema, and attributes the
collector does not emit. The validator is hand-rolled because the
repo's zero-dependency policy rules out a schema-engine dependency;
it is driven entirely by these pinned files, so re-pinning a newer
OCSF version re-derives every expectation.

## Re-pinning

1. Bump `OCSF_VERSION` in `ocsf.js` (and the two README mentions).
2. Re-fetch the file list above at the new tag, replacing these files.
3. Run `npm test` — the validator re-derives requirements/enums from
   the new files and reports exactly what the mapper now violates.
4. Fix the mapper or document a deliberate deviation in `ocsf.js`'s
   header (as `attrs`, `device.type_id: 99`, and `actor.user` are
   documented today).
