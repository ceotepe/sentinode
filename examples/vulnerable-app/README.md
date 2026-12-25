# Vulnerable example app

⚠️ **This app is insecure on purpose.** Every line demonstrates a mistake that
sentinode detects. Do not copy these patterns, and do not deploy this.

It is used by sentinode's tests and docs to show real findings.

```bash
# from the repo root
npx tsx src/cli/index.ts scan examples/vulnerable-app
```

Expected findings: `sql-injection`, `command-injection`, `hardcoded-secret`,
`open-cors`, `missing-security-headers`, `missing-rate-limit`, `unbounded-body`.

`server.js` references `express` and `better-sqlite3` only to look realistic —
the scanner reads the file as text, so you do **not** need to install anything
to reproduce the scan above.
