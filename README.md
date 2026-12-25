# sentinode

[![CI](https://github.com/ceotepe/sentinode/actions/workflows/test.yml/badge.svg)](https://github.com/ceotepe/sentinode/actions)
[![npm](https://img.shields.io/npm/v/@ceotepe/sentinode.svg)](https://www.npmjs.com/package/@ceotepe/sentinode)

> 🇫🇷 [Version française](./README.fr.md)

A developer-friendly security scanner for **Node.js** apps. Find common
vulnerabilities and missing hardening in your code, and safely probe your own
running app, **before you ship to production**.

Written in TypeScript, ships with types, runs fine from plain JavaScript.

```bash
npx @ceotepe/sentinode scan ./src
npx @ceotepe/sentinode probe http://localhost:3000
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
npx @ceotepe/sentinode scan .

# or as a dev dependency
npm install -D @ceotepe/sentinode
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
      - run: npx @ceotepe/sentinode scan . --fail-on high
```

Prefer GitHub code scanning? Emit SARIF and upload it:

```yaml
      - run: npx @ceotepe/sentinode scan . --sarif > sentinode.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: sentinode.sarif }
```

## Programmatic API

```ts
import { scan, probe, formatConsole, exitCodeFor } from "@ceotepe/sentinode";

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

## License

MIT © ceotepe
