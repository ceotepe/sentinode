import type { Rule, Finding, ScannedFile } from "../types.js";
import { locate } from "./helpers.js";

/** CORS reflecting any origin, or enabled with no options at all. */
export const openCors: Rule = {
  id: "open-cors",
  category: "configuration",
  title: "CORS allows any origin",
  check(file: ScannedFile): Finding[] {
    const findings: Finding[] = [];
    for (let i = 0; i < file.lines.length; i++) {
      const line = file.lines[i]!;
      const wildcard = /origin\s*:\s*["'`]\*["'`]/.test(line) ||
        /Access-Control-Allow-Origin["'`]\s*,\s*["'`]\*/.test(line);
      const credentialsWildcard = wildcard && /credentials\s*:\s*true/.test(file.content);
      if (wildcard) {
        findings.push({
          ruleId: this.id,
          severity: credentialsWildcard ? "high" : "medium",
          confidence: "high",
          category: "configuration",
          title: credentialsWildcard
            ? "CORS allows any origin together with credentials"
            : "CORS allows any origin (*)",
          description: credentialsWildcard
            ? "Allowing any origin while also sending credentials lets any website make authenticated requests as your logged-in users."
            : "A wildcard origin lets any website call this API from a browser. It is fine for a truly public, unauthenticated API, but a risk for anything tied to a user session.",
          remediation:
            "Set an explicit allow-list of trusted origins instead of `*`. Never combine `origin: '*'` with `credentials: true`.",
          location: locate(file, i),
          references: ["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"],
        });
      }
    }
    return findings;
  },
};

/** Cookies set without httpOnly / secure. */
export const insecureCookie: Rule = {
  id: "insecure-cookie",
  category: "configuration",
  title: "Cookie set without httpOnly / secure",
  check(file: ScannedFile): Finding[] {
    const findings: Finding[] = [];
    for (let i = 0; i < file.lines.length; i++) {
      const line = file.lines[i]!;
      if (!/\b(cookie|res\.cookie|setCookie)\b/i.test(line)) continue;
      if (!/\{/.test(line)) continue; // only lines that pass an options object
      const missingHttpOnly = !/httpOnly\s*:\s*true/i.test(line);
      const missingSecure = !/secure\s*:\s*true/i.test(line);
      if (missingHttpOnly || missingSecure) {
        findings.push({
          ruleId: this.id,
          severity: "medium",
          confidence: "low",
          category: "configuration",
          title: "Cookie may be missing httpOnly / secure flags",
          description:
            "A cookie is set without `httpOnly: true` (readable by JavaScript, so exposed to XSS) and/or `secure: true` (sent over plain HTTP).",
          remediation:
            "For session/auth cookies set `httpOnly: true`, `secure: true` and `sameSite: 'lax'` (or `'strict'`). Only drop a flag when a cookie genuinely must be read by client JS.",
          location: locate(file, i),
          references: ["https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"],
        });
      }
    }
    return findings;
  },
};

/** TLS verification turned off. */
export const tlsVerificationDisabled: Rule = {
  id: "tls-verification-disabled",
  category: "transport",
  title: "TLS certificate verification disabled",
  check(file: ScannedFile): Finding[] {
    const findings: Finding[] = [];
    for (let i = 0; i < file.lines.length; i++) {
      const line = file.lines[i]!;
      if (
        /rejectUnauthorized\s*:\s*false/.test(line) ||
        /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["'`]?0/.test(line)
      ) {
        findings.push({
          ruleId: this.id,
          severity: "high",
          confidence: "high",
          category: "transport",
          title: "TLS certificate verification is disabled",
          description:
            "`rejectUnauthorized: false` (or `NODE_TLS_REJECT_UNAUTHORIZED=0`) accepts any certificate, which defeats HTTPS and allows man-in-the-middle interception.",
          remediation:
            "Remove this setting. If you need to trust an internal CA, pass its certificate via the `ca` option instead of disabling verification.",
          location: locate(file, i),
          references: ["https://cwe.mitre.org/data/definitions/295.html"],
        });
      }
    }
    return findings;
  },
};
