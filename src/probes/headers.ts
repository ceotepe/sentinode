import type { Probe, Finding, ProbeContext } from "../types.js";
import { get } from "./helpers.js";

interface HeaderCheck {
  header: string;
  severity: Finding["severity"];
  why: string;
  fix: string;
}

const CHECKS: HeaderCheck[] = [
  {
    header: "content-security-policy",
    severity: "medium",
    why: "Without a Content-Security-Policy, an injected script runs with no restriction (XSS impact is maximised).",
    fix: "Set a Content-Security-Policy (helmet's CSP, tuned to your assets).",
  },
  {
    header: "x-content-type-options",
    severity: "low",
    why: "Missing `X-Content-Type-Options: nosniff` lets browsers MIME-sniff responses, which can turn an upload into executable content.",
    fix: "Send `X-Content-Type-Options: nosniff` (helmet does this by default).",
  },
  {
    header: "strict-transport-security",
    severity: "medium",
    why: "No HSTS means a browser can be downgraded to plain HTTP on the next visit.",
    fix: "Send `Strict-Transport-Security` on HTTPS responses (helmet's `hsts`). Only enable once HTTPS is solid.",
  },
  {
    header: "x-frame-options",
    severity: "low",
    why: "No framing protection allows clickjacking (your page embedded in a hostile iframe).",
    fix: "Send `X-Frame-Options: DENY` or a `frame-ancestors` CSP directive.",
  },
];

/** Checks that common hardening headers are present on the target's responses. */
export const securityHeaders: Probe = {
  id: "security-headers",
  category: "headers",
  title: "Security response headers present",
  async run(ctx: ProbeContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const path = ctx.paths[0] ?? "/";
    const res = await get(ctx, path);
    if (res.errored) return findings;

    for (const c of CHECKS) {
      if (!res.headers.has(c.header)) {
        findings.push({
          ruleId: `header-${c.header}`,
          severity: c.severity,
          confidence: "high",
          category: "headers",
          title: `Missing response header: ${c.header}`,
          description: c.why,
          remediation: c.fix,
          target: ctx.baseUrl + path,
          references: ["https://owasp.org/www-project-secure-headers/"],
        });
      }
    }

    // A server version banner is information disclosure.
    const server = res.headers.get("x-powered-by") ?? res.headers.get("server");
    if (res.headers.has("x-powered-by")) {
      findings.push({
        ruleId: "header-x-powered-by",
        severity: "info",
        confidence: "high",
        category: "headers",
        title: "X-Powered-By header exposes the stack",
        description: `The response advertises \`${server}\`, which helps an attacker target known vulnerabilities.`,
        remediation: "Remove it: `app.disable('x-powered-by')` or `helmet()`.",
        target: ctx.baseUrl + path,
      });
    }

    return findings;
  },
};
