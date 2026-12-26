import type { Finding, ScanResult, Severity } from "../types.js";
import { SEVERITY_ORDER } from "../types.js";

const COLORS = {
  reset: "\x1b[0m",
  dim: "\x1b[2m",
  bold: "\x1b[1m",
  red: "\x1b[31m",
  magenta: "\x1b[35m",
  yellow: "\x1b[33m",
  blue: "\x1b[34m",
  gray: "\x1b[90m",
  green: "\x1b[32m",
};

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "CRIT",
  high: "HIGH",
  medium: "MED ",
  low: "LOW ",
  info: "INFO",
};

function sevColor(sev: Severity): string {
  switch (sev) {
    case "critical":
      return COLORS.magenta;
    case "high":
      return COLORS.red;
    case "medium":
      return COLORS.yellow;
    case "low":
      return COLORS.blue;
    default:
      return COLORS.gray;
  }
}

/** Sort most severe first, then by rule id for stable output. */
export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.ruleId.localeCompare(b.ruleId),
  );
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) counts[f.severity]++;
  return counts;
}

export interface ReportOptions {
  color?: boolean;
  /** Hide remediation/description for a terse list. */
  compact?: boolean;
}

/** Human-readable report for a terminal. */
export function formatConsole(result: ScanResult, options: ReportOptions = {}): string {
  const color = options.color ?? true;
  const c = (code: string, s: string) => (color ? code + s + COLORS.reset : s);
  const findings = sortFindings(result.findings);
  const out: string[] = [];

  if (findings.length === 0) {
    out.push(c(COLORS.green, "✓ No findings. ") + c(COLORS.dim, `(${result.scanned} scanned)`));
    return out.join("\n");
  }

  for (const f of findings) {
    const badge = c(sevColor(f.severity) + COLORS.bold, SEVERITY_LABEL[f.severity]);
    const loc = f.location
      ? c(COLORS.dim, ` ${f.location.file}:${f.location.line}`)
      : f.target
        ? c(COLORS.dim, ` ${f.target}`)
        : "";
    out.push(`${badge} ${c(COLORS.bold, f.title)}${loc}  ${c(COLORS.gray, f.ruleId)}`);
    if (f.location?.excerpt) out.push(c(COLORS.dim, `     │ ${f.location.excerpt}`));
    if (!options.compact) {
      out.push(`     ${f.description}`);
      out.push(c(COLORS.green, `     fix: `) + f.remediation);
      if (f.references?.length) out.push(c(COLORS.dim, `     see: ${f.references[0]}`));
    }
    out.push("");
  }

  const counts = countBySeverity(findings);
  const summary = (["critical", "high", "medium", "low", "info"] as Severity[])
    .filter((s) => counts[s] > 0)
    .map((s) => c(sevColor(s), `${counts[s]} ${s}`))
    .join(c(COLORS.dim, " · "));
  out.push(c(COLORS.bold, `${findings.length} findings`) + c(COLORS.dim, "  (") + summary + c(COLORS.dim, ")"));
  return out.join("\n");
}

/** Machine-readable JSON (stable shape for CI and tooling). */
export function formatJson(result: ScanResult): string {
  return JSON.stringify(
    {
      tool: "sentinode",
      startedAt: result.startedAt,
      finishedAt: result.finishedAt,
      scanned: result.scanned,
      summary: countBySeverity(result.findings),
      ...(typeof (result as { suppressed?: number }).suppressed === "number"
        ? { suppressed: (result as { suppressed?: number }).suppressed }
        : {}),
      findings: sortFindings(result.findings),
    },
    null,
    2,
  );
}

/** Minimal SARIF 2.1.0 for GitHub code scanning. */
export function formatSarif(result: ScanResult): string {
  const sarifLevel = (sev: Severity): string =>
    sev === "critical" || sev === "high" ? "error" : sev === "medium" ? "warning" : "note";

  const rules = new Map<string, Finding>();
  for (const f of result.findings) if (!rules.has(f.ruleId)) rules.set(f.ruleId, f);

  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "sentinode",
              informationUri: "https://github.com/ceotepe/sentinode",
              rules: [...rules.values()].map((f) => ({
                id: f.ruleId,
                shortDescription: { text: f.title },
                helpUri: f.references?.[0],
              })),
            },
          },
          results: result.findings.map((f) => ({
            ruleId: f.ruleId,
            level: sarifLevel(f.severity),
            message: { text: `${f.description} Fix: ${f.remediation}` },
            locations: f.location
              ? [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: f.location.file },
                      region: { startLine: f.location.line, startColumn: f.location.column },
                    },
                  },
                ]
              : [],
          })),
        },
      ],
    },
    null,
    2,
  );
}

/**
 * Exit code for CI. Returns 1 when any finding is at or above `threshold`,
 * else 0. `info` threshold means "fail on anything".
 */
export function exitCodeFor(findings: Finding[], threshold: Severity): number {
  const min = SEVERITY_ORDER[threshold];
  return findings.some((f) => SEVERITY_ORDER[f.severity] >= min) ? 1 : 0;
}
