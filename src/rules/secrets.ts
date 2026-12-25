import type { Rule, Finding, ScannedFile } from "../types.js";
import { locate, isLikelyComment } from "./helpers.js";

interface SecretPattern {
  name: string;
  re: RegExp;
}

/**
 * Well-known secret shapes. These match the token itself, not an assignment,
 * so they catch a key however it reaches the file.
 */
const PATTERNS: SecretPattern[] = [
  { name: "AWS access key id", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "GitHub token", re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/ },
  { name: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: "Google API key", re: /\bAIza[0-9A-Za-z_\-]{35}\b/ },
  { name: "Stripe secret key", re: /\bsk_live_[0-9a-zA-Z]{16,}\b/ },
  { name: "JSON Web Token", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { name: "Private key block", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/ },
];

/**
 * Generic `password = "..."` / `secret: "..."` with a non-trivial literal.
 * Placeholder-ish values are ignored to cut noise.
 */
const ASSIGNMENT =
  /\b(password|passwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key)\b\s*[:=]\s*["'`]([^"'`]{6,})["'`]/i;

const PLACEHOLDER = /^(x{3,}|\*{3,}|changeme|placeholder|your[_-].*|example|<.*>|\$\{.*\}|process\.env)/i;

export const hardcodedSecret: Rule = {
  id: "hardcoded-secret",
  category: "secrets",
  title: "Hard-coded secret or credential",
  check(file: ScannedFile): Finding[] {
    // Skip lockfiles and declaration files: too noisy, rarely a real leak.
    if (/\.(lock|map|d\.ts)$/.test(file.path)) return [];

    // Test fixtures and mocks routinely hold throwaway passwords/tokens. There a
    // generic `password = "..."` is expected, not a leak — so skip the generic
    // assignment rule in those files. Real credential SHAPES (AWS/Stripe/JWT/
    // private keys) are still flagged everywhere: a live key committed to a test
    // is still a leak.
    const isTestOrMock =
      /(^|\/)(tests?|__tests__|__mocks__|mocks?|fixtures?|e2e|spec|stories)\//i.test(file.path) ||
      /\.(test|spec|stories|mock|mocks|fixture)\./i.test(file.path) ||
      /mock/i.test(file.path);

    const findings: Finding[] = [];
    for (let i = 0; i < file.lines.length; i++) {
      const line = file.lines[i]!;
      if (isLikelyComment(line)) continue;

      for (const p of PATTERNS) {
        if (p.re.test(line)) {
          findings.push(make(this.id, file, i, p.name, "high"));
          break;
        }
      }

      if (isTestOrMock) continue; // high-signal shapes above still apply

      const assign = ASSIGNMENT.exec(line);
      if (assign && !PLACEHOLDER.test(assign[2]!.trim())) {
        findings.push(make(this.id, file, i, `inline ${assign[1]!.toLowerCase()}`, "medium"));
      }
    }
    return findings;
  },
};

function make(
  ruleId: string,
  file: ScannedFile,
  lineIndex: number,
  what: string,
  severity: Finding["severity"],
): Finding {
  return {
    ruleId,
    severity,
    confidence: "medium",
    category: "secrets",
    title: `Possible hard-coded secret (${what})`,
    description:
      "A value that looks like a credential is written directly in the source. Anything committed to the repository is effectively public to everyone with repo access and stays in git history.",
    remediation:
      "Move the secret to an environment variable (read via `process.env`) or a secrets manager, add the file pattern to `.gitignore`, and rotate the exposed credential now — removing the line does not undo the exposure.",
    location: locate(file, lineIndex),
    references: ["https://cwe.mitre.org/data/definitions/798.html"],
  };
}
