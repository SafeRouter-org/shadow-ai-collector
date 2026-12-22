# Security policy

## Reporting

Email **contact@saferouter.in** with a description, reproduction steps and the
affected version. Please do not open a public issue.

We aim to acknowledge within 3 business days and to ship a fix or mitigation
within 30 days for confirmed issues.

## In scope

- Ingest (`POST /events`, `POST /enroll`): authentication bypasses, validation
  escapes, rate-limit circumvention, request smuggling through the body parser.
- The event contract enforcement: a path that would store content fields the
  schema does not define, or keep unknown fields that should be discarded.
- The dashboard and admin API: XSS, broken access control (ingest token
  gaining reads, admin endpoints reachable without the admin token), token
  leakage in logs or error bodies.
- Enrollment: credential material exposed through listing endpoints, hash
  collisions that matter in practice, revocation not taking effect.
- The OCSF/CSV exports and cursor pagination: injection through exported
  fields, cursor forgeries that read outside the retention window.

## Out of scope

- The limits stated in the README: single-process operation, SQLite capacity,
  the absence of multi-user administration, best-effort webhooks.
- A compromise of the host or of the reverse proxy.
- The inherent properties of shared bearer tokens when an operator chooses
  not to use enrollment (documented; enrollment is the mitigation).

## Known limitations

- Without device enrollment, every reporter shares the ingest token, so
  events are forgeable by anyone holding it. Enrollment is the mitigation;
  see README "Honest limitations".
- `decidedBy` on governance decisions is a caller-supplied display name, not
  a verified identity. Treat the data as awareness telemetry, not
  evidence-grade audit.
- The dashboard keeps the admin token in `sessionStorage` (the standard
  browser-storage limitation).

## Design commitments

- Metadata only: no prompt, file or matched text is stored or transmitted,
  enforced by field whitelisting rather than convention.
- Fail closed: no ingest token, no startup; no admin token, no reads.
- Enrollment secrets stored hashed; plaintext shown once.
- Revocation takes effect immediately; revoked device rows are kept so fleet
  history is not silently rewritten.
