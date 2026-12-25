import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import type {
  Finding,
  ScanOptions,
  ScanResult,
  ScannedFile,
  Rule,
} from "./types.js";
import { allRules } from "./rules/index.js";

const DEFAULT_IGNORE = [
  "node_modules",
  ".git",
  "dist",
  "build",
  "coverage",
  ".next",
  ".cache",
  "vendor",
];

const SCANNED_EXT = /\.(js|cjs|mjs|jsx|ts|cts|mts|tsx)$/;

/** Collect source files under `root`, honouring ignore fragments. */
export function collectFiles(root: string, ignore: string[]): ScannedFile[] {
  const out: ScannedFile[] = [];
  const skip = new Set([...DEFAULT_IGNORE, ...ignore]);

  const walk = (dir: string): void => {
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const name of entries) {
      if (skip.has(name)) continue;
      const abs = join(dir, name);
      let st;
      try {
        st = statSync(abs);
      } catch {
        continue;
      }
      if (st.isDirectory()) {
        walk(abs);
      } else if (SCANNED_EXT.test(name)) {
        const content = readFileSync(abs, "utf8");
        out.push({
          path: relative(root, abs).split(sep).join("/"),
          absolutePath: abs,
          content,
          lines: content.split(/\r?\n/),
        });
      }
    }
  };

  walk(root);
  return out;
}

function pickRules(options: ScanOptions): Rule[] {
  let rules = allRules;
  if (options.only?.length) {
    const only = new Set(options.only);
    rules = rules.filter((r) => only.has(r.id));
  }
  if (options.skip?.length) {
    const skip = new Set(options.skip);
    rules = rules.filter((r) => !skip.has(r.id));
  }
  return rules;
}

/**
 * Project-level checks for things that are about an *absence*, which a
 * per-file rule cannot see: an Express app with no security headers middleware
 * and no rate limiter anywhere in the codebase.
 */
function projectChecks(files: ScannedFile[]): Finding[] {
  const findings: Finding[] = [];
  // Strip comments so prose that merely mentions "helmet" or "rate limit"
  // (including this example app's own comments) does not mask a real absence.
  const stripComments = (s: string): string =>
    s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
  const all = files.map((f) => stripComments(f.content)).join("\n");

  const usesExpress = /require\(["'`]express["'`]\)|from\s+["'`]express["'`]/.test(all);
  if (!usesExpress) return findings;

  const appFile = files.find((f) => /\b(express\(\)|=\s*express\()/.test(f.content));
  const where = appFile ? { file: appFile.path, line: 1 } : undefined;

  // Match real usage (import / require / call), not the word in a comment.
  const hasHelmet = /require\(["'`]helmet["'`]\)|from\s+["'`]helmet["'`]|\bhelmet\s*\(/.test(all);
  if (!hasHelmet) {
    findings.push({
      ruleId: "missing-security-headers",
      severity: "medium",
      confidence: "medium",
      category: "headers",
      title: "No security-headers middleware detected",
      description:
        "The app uses Express but nothing sets security response headers (Content-Security-Policy, X-Content-Type-Options, Strict-Transport-Security, …). These headers are a cheap, broad layer of defence against XSS, clickjacking and MIME sniffing.",
      remediation:
        "Add `helmet`: `import helmet from 'helmet'; app.use(helmet())`. Then tune the Content-Security-Policy for your app.",
      location: where,
      references: ["https://helmetjs.github.io/", "https://owasp.org/www-project-secure-headers/"],
    });
  }

  const hasRateLimit =
    /require\(["'`][^"'`]*(rate-?limit|slow-down)[^"'`]*["'`]\)|from\s+["'`][^"'`]*(rate-?limit|slow-down)[^"'`]*["'`]|\brateLimit\s*\(|\blimiter\s*\(/i.test(all);
  if (!hasRateLimit) {
    findings.push({
      ruleId: "missing-rate-limit",
      severity: "medium",
      confidence: "medium",
      category: "resilience",
      title: "No rate limiting detected",
      description:
        "No rate-limiting middleware was found. Without it, a single client can hammer login, search or write endpoints — enabling brute-force, scraping and easy resource exhaustion.",
      remediation:
        "Add `express-rate-limit` (and consider `express-slow-down`) on public and auth endpoints, plus limits at your reverse proxy / load balancer. Confirm with sentinode's `probe --checks resilience`.",
      location: where,
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html"],
    });
  }

  const hasBodyLimit = /limit\s*:\s*["'`]?\d/.test(all);
  const parsesBody = /express\.json\(|bodyParser\.json\(/.test(all);
  if (parsesBody && !hasBodyLimit) {
    findings.push({
      ruleId: "unbounded-body",
      severity: "low",
      confidence: "medium",
      category: "resilience",
      title: "JSON body parser without a size limit",
      description:
        "`express.json()` is used without a `limit`. A large payload can consume memory and CPU, a cheap denial-of-service vector.",
      remediation:
        "Set a limit that fits your API, e.g. `express.json({ limit: '100kb' })`.",
      location: where,
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html"],
    });
  }

  return findings;
}

/** Run the static scanner over a directory. */
export function scan(options: ScanOptions): ScanResult {
  const startedAt = new Date().toISOString();
  const files = collectFiles(options.root, options.ignore ?? []);
  const rules = pickRules(options);

  const findings: Finding[] = [];
  for (const file of files) {
    for (const rule of rules) {
      try {
        findings.push(...rule.check(file));
      } catch {
        // A rule must never crash the whole scan.
      }
    }
  }

  // Project-level checks respect only/skip too. An empty `only` means "no
  // filter", so normalise it away first.
  const onlyList = options.only?.length ? options.only : undefined;
  const runProject =
    (!onlyList || onlyList.some((id) => PROJECT_IDS.has(id))) &&
    !(options.skip ?? []).some((id) => PROJECT_IDS.has(id));
  if (runProject) {
    const only = onlyList ? new Set(onlyList) : null;
    const skip = new Set(options.skip ?? []);
    for (const f of projectChecks(files)) {
      if (only && !only.has(f.ruleId)) continue;
      if (skip.has(f.ruleId)) continue;
      findings.push(f);
    }
  }

  return {
    findings,
    scanned: files.length,
    startedAt,
    finishedAt: new Date().toISOString(),
  };
}

const PROJECT_IDS = new Set([
  "missing-security-headers",
  "missing-rate-limit",
  "unbounded-body",
]);
