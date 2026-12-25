#!/usr/bin/env node
import { scan } from "../scanner.js";
import { probe } from "../runner.js";
import { allRules } from "../rules/index.js";
import { allProbes } from "../probes/index.js";
import {
  formatConsole,
  formatJson,
  formatSarif,
  exitCodeFor,
} from "../report/index.js";
import type { ScanResult, Severity } from "../types.js";

const HELP = `
sentinode — security scanner for your Node.js apps

USAGE
  sentinode scan [dir]            Static analysis of your source (default: .)
  sentinode probe <url>           Safe dynamic checks against YOUR running app
  sentinode list                  List all rules and probes

COMMON OPTIONS
  --json                          Output JSON
  --sarif                         Output SARIF 2.1.0 (GitHub code scanning)
  --no-color                      Disable colours
  --compact                       One line per finding
  --fail-on <sev>                 Exit 1 if a finding is >= sev
                                  (critical|high|medium|low|info; default: high)
  --only <ids>                    Comma-separated rule/probe ids or categories
  --skip <ids>                    Comma-separated ids/categories to skip

scan OPTIONS
  --ignore <frags>                Comma-separated path fragments to ignore

probe OPTIONS
  --paths <list>                  Comma-separated endpoints (default: /)
  --timeout <ms>                  Per-request timeout (default: 5000)
  --max-requests <n>              Hard cap per probe (default: 30)

NOTES
  probe only targets localhost / private hosts by default. For a staging host
  you are authorised to test, set SENTINODE_ALLOW_REMOTE=1.
  sentinode performs non-destructive checks only. Only test apps you own.

EXAMPLES
  sentinode scan ./src --fail-on medium
  sentinode scan . --json > report.json
  sentinode probe http://localhost:3000 --paths /,/api/users
`;

interface Args {
  _: string[];
  flags: Record<string, string | boolean>;
}

function parse(argv: string[]): Args {
  const _: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      _.push(a);
    }
  }
  return { _, flags };
}

function csv(v: string | boolean | undefined): string[] {
  return typeof v === "string" ? v.split(",").map((s) => s.trim()).filter(Boolean) : [];
}

function emit(result: ScanResult, flags: Record<string, string | boolean>): number {
  if (flags.json) {
    process.stdout.write(formatJson(result) + "\n");
  } else if (flags.sarif) {
    process.stdout.write(formatSarif(result) + "\n");
  } else {
    const color = flags["no-color"] ? false : process.stdout.isTTY !== false;
    process.stdout.write(
      formatConsole(result, { color, compact: Boolean(flags.compact) }) + "\n",
    );
  }
  const threshold = (typeof flags["fail-on"] === "string" ? flags["fail-on"] : "high") as Severity;
  return exitCodeFor(result.findings, threshold);
}

async function main(): Promise<number> {
  const { _, flags } = parse(process.argv.slice(2));
  const command = _[0];

  if (!command || flags.help || command === "help") {
    process.stdout.write(HELP);
    return 0;
  }

  if (command === "list") {
    const lines: string[] = ["RULES (static):"];
    for (const r of allRules) lines.push(`  ${r.id.padEnd(28)} ${r.category.padEnd(14)} ${r.title}`);
    lines.push("  missing-security-headers     headers         No security-headers middleware (project)");
    lines.push("  missing-rate-limit            resilience      No rate limiting (project)");
    lines.push("  unbounded-body                resilience      JSON body parser without a size limit (project)");
    lines.push("", "PROBES (dynamic):");
    for (const p of allProbes) lines.push(`  ${p.id.padEnd(28)} ${p.category.padEnd(14)} ${p.title}`);
    process.stdout.write(lines.join("\n") + "\n");
    return 0;
  }

  if (command === "scan") {
    const result = scan({
      root: _[1] ?? ".",
      ignore: csv(flags.ignore),
      only: csv(flags.only),
      skip: csv(flags.skip),
    });
    return emit(result, flags);
  }

  if (command === "probe") {
    const url = _[1];
    if (!url) {
      process.stderr.write("probe needs a URL, e.g. sentinode probe http://localhost:3000\n");
      return 2;
    }
    try {
      const result = await probe({
        baseUrl: url,
        paths: csv(flags.paths).length ? csv(flags.paths) : undefined,
        timeoutMs: typeof flags.timeout === "string" ? Number(flags.timeout) : undefined,
        maxRequests: typeof flags["max-requests"] === "string" ? Number(flags["max-requests"]) : undefined,
        only: csv(flags.only),
        skip: csv(flags.skip),
      });
      return emit(result, flags);
    } catch (err) {
      process.stderr.write(`${(err as Error).message}\n`);
      return 2;
    }
  }

  process.stderr.write(`Unknown command: ${command}\n${HELP}`);
  return 2;
}

main().then(
  (code) => process.exit(code),
  (err) => {
    process.stderr.write(`sentinode crashed: ${(err as Error).stack ?? err}\n`);
    process.exit(2);
  },
);
