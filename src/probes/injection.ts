import type { Probe, Finding, ProbeContext } from "../types.js";
import { get, DB_ERROR_SIGNATURES, STACK_SIGNATURES } from "./helpers.js";

/**
 * Non-destructive SQL-injection probe. It appends a classic *read-only* test
 * string (a single quote) to a query parameter and looks for a database error
 * leaking into the response. It never sends stacked queries, UNION dumps,
 * time-based payloads or anything that writes — the goal is to reveal that
 * input reaches SQL unsanitised, not to extract or change data.
 */
const PROBE_VALUE = "1'\"";

export const sqlInjectionReflection: Probe = {
  id: "sql-injection-probe",
  category: "injection",
  title: "SQL error leakage on malformed input",
  async run(ctx: ProbeContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    let sent = 0;

    for (const path of ctx.paths) {
      if (sent >= ctx.maxRequests) break;
      // Baseline: a benign request.
      const sep = path.includes("?") ? "&" : "?";
      const probed = `${path}${sep}q=${encodeURIComponent(PROBE_VALUE)}&id=${encodeURIComponent(PROBE_VALUE)}`;
      const res = await get(ctx, probed);
      sent++;
      if (res.errored) continue;

      const dbLeak = DB_ERROR_SIGNATURES.find((re) => re.test(res.body));
      if (dbLeak) {
        findings.push({
          ruleId: this.id,
          severity: "critical",
          confidence: "high",
          category: "injection",
          title: "Database error leaked when input contained a quote",
          description:
            "Sending a quote in a query parameter produced a database error in the response. That means the value reached SQL without being parameterised — the endpoint is very likely injectable.",
          remediation:
            "Use parameterised queries for this endpoint and stop returning raw errors to clients. Re-scan the source with sentinode to find the query.",
          target: ctx.baseUrl + path,
          references: ["https://cwe.mitre.org/data/definitions/89.html"],
        });
        continue;
      }

      const stackLeak = STACK_SIGNATURES.find((re) => re.test(res.body));
      if (stackLeak && res.status >= 500) {
        findings.push({
          ruleId: "error-leakage",
          severity: "medium",
          confidence: "medium",
          category: "configuration",
          title: "Server stack trace leaked on malformed input",
          description:
            "The endpoint returned a stack trace / internal error details on unexpected input. This leaks file paths, dependencies and logic to an attacker.",
          remediation:
            "Return generic error messages to clients and log details server-side only. In Express, add a final error handler that hides internals in production.",
          target: ctx.baseUrl + path,
          references: ["https://cwe.mitre.org/data/definitions/209.html"],
        });
      }
    }

    return findings;
  },
};
