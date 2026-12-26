# sentinode

[![npm version](https://img.shields.io/npm/v/@ceo_tepe/sentinode.svg)](https://www.npmjs.com/package/@ceo_tepe/sentinode)
[![CI](https://github.com/ceotepe/sentinode/actions/workflows/test.yml/badge.svg)](https://github.com/ceotepe/sentinode/actions)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

> 🇫🇷 [Version française](./README.fr.md)

A developer-friendly security scanner for **Node.js** apps. Find common
vulnerabilities and missing hardening in your code, and safely probe your own
running app, **before you ship to production**.

Written in TypeScript, ships with types, runs fine from plain JavaScript.

```bash
npx @ceo_tepe/sentinode scan ./src
npx @ceo_tepe/sentinode probe http://localhost:3000
```

## Why

Most security tooling is either heavy (full SAST platforms) or aimed at
auditors. sentinode is built for the developer who just wants a fast, honest
answer to *"did I leave anything obvious open before I deploy?"* — in CI or on
their laptop, in seconds, with a clear fix for every finding.

## What it does

sentinode has two modes. Both produce the same kind of **findings** (severity,
location, a plain-language explanation, and a concrete fix).

### 1. `scan` — static analysis of your source

No app needs to be running. It reads your `.js` / `.ts` files and flags:

| Rule | Severity | Catches |
|---|---|---|
| `sql-injection` | critical | SQL built by string concatenation / interpolation |
| `command-injection` | critical | `exec`/`execSync` with a dynamic command |
| `dangerous-eval` | high | `eval` / `new Function` |
| `hardcoded-secret` | high/med | API keys, tokens, private keys, inline passwords |
| `open-cors` | high/med | `Access-Control-Allow-Origin: *`, esp. with credentials |
| `insecure-cookie` | med | cookies without `httpOnly` / `secure` |
| `tls-verification-disabled` | high | `rejectUnauthorized: false` |
| `missing-security-headers` | med | Express app with no `helmet` |
| `missing-rate-limit` | med | no rate limiting anywhere |
| `unbounded-body` | low | `express.json()` with no size limit |

### 2. `probe` — safe dynamic checks against your running app

Point it at your own app and it runs **non-destructive, bounded** checks:

- **Security headers** actually present on responses (CSP, HSTS, nosniff, …).
- **SQL-injection reflection**: sends a single quote and checks whether a
  database error leaks back — a strong signal that input reaches SQL unescaped.
  It never sends destructive, stacked, UNION or time-based payloads.
- **Rate-limiting / resilience**: a small, hard-capped burst (≤ 30 requests) to
  see whether a rate limiter engages. This is a *check*, not a stress test or a
  flood.
- **Error leakage**: stack traces exposed to clients.

> **Scope & safety.** sentinode is for testing applications **you own or are
> authorised to test**. `probe` refuses non-local targets by default; for a
> staging host you control, opt in with `SENTINODE_ALLOW_REMOTE=1`. It does not
> perform denial-of-service attacks, data exfiltration, or any destructive
> action — by design.

## Install

```bash
# one-off
npx @ceo_tepe/sentinode scan .

# or as a dev dependency
npm install -D @ceo_tepe/sentinode
```

Requires Node.js ≥ 20.

## CLI

```
sentinode scan [dir]       Static analysis of your source (default: .)
sentinode probe <url>      Safe dynamic checks against YOUR running app
sentinode list             List every rule and probe

  --json                   Machine-readable JSON
  --sarif                  SARIF 2.1.0 (GitHub code scanning)
  --fail-on <sev>          Exit 1 if a finding is >= sev (default: high)
  --only <ids>             Run only these rule/probe ids or categories
  --skip <ids>             Skip these
  --compact                One line per finding
  --no-color

scan:  --ignore <frags>
probe: --paths <list>  --timeout <ms>  --max-requests <n>
```

### Examples

```bash
# Fail the build on anything medium or worse
sentinode scan ./src --fail-on medium

# JSON report for another tool
sentinode scan . --json > sentinode.json

# Probe a couple of endpoints
sentinode probe http://localhost:3000 --paths /,/api/users

# Only the SQL rules
sentinode scan . --only sql-injection,command-injection
```

## Use it in CI

```yaml
# .github/workflows/security.yml
name: security
on: [push, pull_request]
jobs:
  sentinode:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 20 }
      - run: npx @ceo_tepe/sentinode scan . --fail-on high
```

Prefer GitHub code scanning? Emit SARIF and upload it:

```yaml
      - run: npx @ceo_tepe/sentinode scan . --sarif > sentinode.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: sentinode.sarif }
```

### Adopt on an existing codebase with a baseline

An existing project usually has findings you have reviewed and accepted. A
**baseline** records them so CI fails only on *new* issues:

```bash
# once, locally — writes the file with today's findings:
sentinode scan . --baseline .sentinode-baseline.json
git add .sentinode-baseline.json

# in CI — reports only findings not in the baseline:
sentinode scan . --baseline .sentinode-baseline.json --fail-on high
```

Fingerprints ignore line numbers, so a finding does not come back when code
moves. Re-accept the current state with `--update-baseline`.

## Embed in your app (dashboard + live overview)

Beyond the one-off CLI, sentinode can run **inside** your app as middleware. It
scans your source, probes your own running deployment ("the domain"), and serves
a **dashboard page** where you see every finding and its fix. When everything is
green you flip one switch to turn it off — no code to remove.

```ts
import express from "express";
import { sentinode } from "@ceo_tepe/sentinode/express";

const app = express();

app.use(sentinode({
  // Off in production by default; this opts in. Or set SENTINODE_ENABLED=true.
  enabled: process.env.NODE_ENV !== "production" || process.env.SENTINODE_ON === "1",
  scan:  { root: process.cwd() },            // static analysis of your code
  probe: { enabled: true, paths: ["/", "/api"] }, // probes THIS app's own origin
  baseline: ".sentinode-baseline.json",      // optional: show only NEW findings
  dashboard: {
    path: "/_sentinode",
    token: process.env.SENTINODE_TOKEN,      // required in production
  },
}));

app.listen(3000);
// open http://localhost:3000/_sentinode
```

The dashboard lists findings by severity with remediation, shows what was
scanned and which origin was probed, and has a **Re-run** button. A JSON API is
at `<path>/api/report`, and `POST <path>/api/run` triggers a fresh run.

With `baseline` set (same file as the CLI), the dashboard hides findings you have
already accepted and shows only **new** ones — so the page says the same thing as
your CI gate. The header notes how many were hidden, and the JSON report carries a
`suppressed` count.

![sentinode dashboard — overview of code and live-domain findings](docs/screenshots/dashboard-overview.jpg)

<details>
<summary>More views</summary>

A finding expanded, with the offending code, a concrete fix and references:

![A finding expanded with its fix](docs/screenshots/dashboard-finding-expanded.jpg)

The footer: turn sentinode off with one switch once you're done:

![The disable switch in the dashboard footer](docs/screenshots/dashboard-disable-note.jpg)

</details>

### Analysing the live domain in production

With `probe.enabled`, the monitor checks the **running deployment it lives in**:
security headers actually served, error leakage, rate-limiting — an honest
overview of the real system, not just the source. Probing your own origin is
authorised by definition, so it works on your production domain. Everything is
opt-in per environment through the config below.

### Turn it off when you're done

Once you've reviewed the dashboard and fixed what matters, disable sentinode
without uninstalling:

```bash
SENTINODE_ENABLED=false   # env switch — the middleware becomes a pure no-op
```

or pass `{ enabled: false }`. Keeping the package in place means you can flip it
back on before the next release.

### Safety by default

A public list of your vulnerabilities would itself be a vulnerability, so the
dashboard is deliberately locked down:

- **Disabled in production** unless you explicitly enable it.
- **Requires a token** in production (`SENTINODE_TOKEN` or `dashboard.token`).
- **Local-only in production** by default (`dashboard.localOnly`) — reach it over
  an SSH tunnel to localhost, or set `localOnly: false` once a token is set.
- Served with `noindex` / `no-store`.

### Configuration

| Option | Default | Env override |
|---|---|---|
| `enabled` | on, except in production | `SENTINODE_ENABLED` |
| `scan.enabled` / `scan.root` | `true` / `cwd()` | — |
| `probe.enabled` / `probe.target` | `true` / own origin | `SENTINODE_SELF_URL` |
| `probe.paths` | `["/"]` | — |
| `dashboard.enabled` / `dashboard.path` | `true` / `/_sentinode` | — |
| `dashboard.token` | — | `SENTINODE_TOKEN` |
| `dashboard.localOnly` | `true` in prod | — |
| `runOnStart` | `true` | — |
| `intervalMs` | `0` (no schedule) | — |
| `failOn` | `high` | — |

Not on Express? Use the framework-agnostic core:

```ts
import { createMonitor, handle } from "@ceo_tepe/sentinode";
const monitor = createMonitor({ /* config */ });
// In your request handler, call handle(monitor, requestInfo) and send the result.
```

## Programmatic API

```ts
import { scan, probe, formatConsole, exitCodeFor } from "@ceo_tepe/sentinode";

const result = scan({ root: "./src" });
console.log(formatConsole(result));
process.exit(exitCodeFor(result.findings, "high"));

const dyn = await probe({ baseUrl: "http://localhost:3000", paths: ["/", "/api"] });
```

Every finding has this shape:

```ts
interface Finding {
  ruleId: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  confidence: "low" | "medium" | "high";
  category: string;
  title: string;
  description: string;
  remediation: string;
  location?: { file: string; line: number; excerpt?: string };
  target?: string;
  references?: string[];
}
```

## What sentinode is *not*

- Not a replacement for a professional pentest or audit.
- Not a dependency/CVE scanner — use `npm audit` / Dependabot alongside it.
- Not exhaustive: it catches *common, obvious* mistakes with high signal. A
  clean sentinode run means "no obvious holes", not "provably secure".

Think of it as a fast first pass that catches the mistakes that cause most real
incidents.

## How findings are tuned

Rules carry a **confidence** level. Static rules are pattern-based (so they work
on both JS and TS without a full parser), which means some findings are
heuristics — the confidence field tells you how sure to be. The goal is high
signal: few false positives, every finding with an actionable fix.

## Contributing

Issues and PRs welcome — especially new rules and probes. A rule is a small
object with a `check(file)` method; a probe implements `run(ctx)`. See
`src/rules/` and `src/probes/` for examples, and add a test in `test/`.

```bash
npm install
npm test
npm run build
```

## Reporting a vulnerability

Found a security issue in sentinode itself? Please **do not** open a public
issue. Report it privately through GitHub Security Advisories
([Report a vulnerability](https://github.com/ceotepe/sentinode/security/advisories/new)),
and you will get a response as soon as possible.

## License

MIT © ceotepe
