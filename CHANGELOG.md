# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-26

### Added

- **Baseline-aware dashboard & monitor**: pass `baseline: "<file>"` to
  `sentinode(...)` (or set `SENTINODE_BASELINE`) and the embedded dashboard hides
  findings already recorded in the baseline, showing only what is **new** — the
  page now mirrors the CI gate. The header shows how many were hidden, the JSON
  report (`/api/report`) echoes a `suppressed` count, and the empty state reads
  "No new findings". A missing or invalid baseline file hides nothing.

## [0.2.0] - 2026-12-26

### Added

- **Baseline** (`--baseline <file>`): record the findings you have already
  reviewed and accepted so later scans report only what is **new** — ideal for
  adopting the scan as a CI gate on an existing codebase without failing on
  known issues. The first run writes the file; later runs compare against it.
  Fingerprints ignore line numbers, so a finding does not resurface when code
  moves. `--update-baseline` re-accepts the current state. Exposed
  programmatically as `writeBaseline` / `applyBaseline` / `fingerprint`.

## [0.1.0] - 2026-12-25

First public release, published as `@ceo_tepe/sentinode` on npm.

### Added

- **Static analysis (`scan`)** of JavaScript/TypeScript source, with rules for:
  SQL injection, command injection, `eval`/`new Function`, hard-coded secrets,
  open CORS, disabled TLS verification, insecure cookies, missing security
  headers (helmet), missing rate limiting, and unbounded request bodies. Tuned
  for a low false-positive rate (Prisma tagged templates, REST URLs and UI text
  are not flagged; `RegExp.exec` is not mistaken for a shell call).
- **Safe dynamic probes (`probe`)** against your own running app: security
  response headers, SQL error leakage, and rate-limiting presence. Checks are
  non-destructive and bounded (never a flood), and non-local targets are refused
  by default (`SENTINODE_ALLOW_REMOTE=1` to opt in).
- **Embedded monitor + web dashboard** served as Express middleware
  (`@ceo_tepe/sentinode/express`): combines static and live-domain findings,
  probes the running origin automatically on the first request, and renders a
  page where findings and fixes are reviewed. A single switch
  (`SENTINODE_ENABLED=false`) turns it into a no-op without uninstalling.
- **Dashboard hardening**: disabled in production unless enabled, token-protected,
  local-only and `noindex` by default.
- **Output & integration**: human-readable console, JSON, and SARIF 2.1.0
  (GitHub code scanning); CI-friendly `--fail-on` exit codes; programmatic API.
- TypeScript, usable from JavaScript. Node.js >= 20 at runtime.

[Unreleased]: https://github.com/ceotepe/sentinode/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/ceotepe/sentinode/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ceotepe/sentinode/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ceotepe/sentinode/releases/tag/v0.1.0
