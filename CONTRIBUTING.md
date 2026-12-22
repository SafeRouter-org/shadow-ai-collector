# Contributing

Thanks for helping. The most useful contributions are conformance coverage,
collector ports, SIEM integrations and docs.

## Setup

```sh
npm test               # unit tests (built-in runner, in-memory store)
npm run test:spec      # validate the specification files
npm run test:conformance  # black-box contract suite, against a running instance
```

The runtime is dependency-free by design: Node's built-in `http` and
`node:sqlite` only. Do not add runtime dependencies.

## Good first issues

1. **Conformance checks**: add a case to `spec/conformance/run.mjs` for
   behaviour that is documented but not yet pinned (both modes should pass).
2. **Collector ports**: implement the contract in Rust, Go or Python and
   certify it with the conformance suite.
3. **Dashboard panels** for device inventory (`/api/devices`) and governance
   decisions (`/api/decisions`), which are currently API-only.
4. **Docs**: anything unclear in `README.md`, `QUICKSTART.md` or `spec/`.

## Ground rules

- **Spec first.** Changes to the shared event contract are PRs to `spec/`
  before any implementation change; implementations follow the contract.
- The event schema is metadata-only. A change that adds content fields will
  be rejected.
- Never submit real client data, credentials or personal information in an
  issue, test or PR. Use synthetic identifiers.
- Keep zero runtime dependencies; no remote code, no CDN assets.
- OCSF mapping changes must keep the CI validation against the pinned schema
  in `spec/ocsf/` green.

## Developer Certificate of Origin

By submitting a PR you certify the [DCO](https://developercertificate.org/):
you wrote the contribution (or have the right to submit it) and it may be
distributed under the project's license. Sign commits with `git commit -s`.

## Security

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
