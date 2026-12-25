import type { Rule, Finding, ScannedFile } from "../types.js";
import { locate, isLikelyComment } from "./helpers.js";

/**
 * SQL built by string concatenation or template literals that splice in a
 * variable. We look for a SQL keyword followed by `+ variable` or a `${...}`
 * interpolation inside a quoted/backtick string that reaches a db call.
 *
 * Heuristic, so confidence is medium: a template literal that only interpolates
 * a constant is a false positive, which is why we require a SQL verb nearby.
 */
const SQL_VERB = /\b(SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|INTO|VALUES)\b/i;

export const sqlInjection: Rule = {
  id: "sql-injection",
  category: "injection",
  title: "SQL query built from untrusted input",
  check(file: ScannedFile): Finding[] {
    const findings: Finding[] = [];
    for (let i = 0; i < file.lines.length; i++) {
      const line = file.lines[i]!;
      if (isLikelyComment(line)) continue;
      if (!SQL_VERB.test(line)) continue;

      // A quoted string on the line AND a quote immediately followed by
      // `+ identifier` (string concatenation). Robust to quotes nested inside
      // the SQL text, e.g. ... name = '" + name.
      const concatenated = /["'`]\s*\+\s*[A-Za-z_$]/.test(line) || /[A-Za-z_$\)]\s*\+\s*["'`]/.test(line);
      const interpolated = /`[^`]*\b(SELECT|INSERT|UPDATE|DELETE|WHERE|FROM)\b[^`]*\$\{[^}]+\}/i.test(line);

      if (concatenated || interpolated) {
        findings.push({
          ruleId: this.id,
          severity: "critical",
          confidence: interpolated ? "medium" : "high",
          category: "injection",
          title: "SQL query built by string concatenation or interpolation",
          description:
            "A SQL statement mixes a SQL keyword with a concatenated or `${}`-interpolated value. If any part comes from a request, an attacker can change the query (SQL injection).",
          remediation:
            "Use parameterised queries / prepared statements: pass values as a separate array (e.g. `db.query('SELECT * FROM users WHERE id = $1', [id])`) or use a query builder / ORM that parameterises for you. Never concatenate request data into SQL text.",
          location: locate(file, i),
          references: [
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/89.html",
          ],
        });
      }
    }
    return findings;
  },
};

/**
 * Shell execution with a concatenated/interpolated command string. `exec`,
 * `execSync` and `spawn('sh', ['-c', ...])` run through a shell, so untrusted
 * input becomes command injection.
 */
export const commandInjection: Rule = {
  id: "command-injection",
  category: "injection",
  title: "Shell command built from untrusted input",
  check(file: ScannedFile): Finding[] {
    const findings: Finding[] = [];
    const call = /\b(exec|execSync)\s*\(/;
    for (let i = 0; i < file.lines.length; i++) {
      const line = file.lines[i]!;
      if (isLikelyComment(line)) continue;
      if (!call.test(line)) continue;
      const dynamic = /\$\{[^}]+\}/.test(line) || /["'`][^"'`]*["'`]?\s*\+\s*\w/.test(line);
      if (dynamic) {
        findings.push({
          ruleId: this.id,
          severity: "critical",
          confidence: "medium",
          category: "injection",
          title: "Shell command built with a dynamic value",
          description:
            "A value is concatenated or interpolated into a command passed to `exec`/`execSync`, which runs it through a shell. Untrusted input here allows command injection (e.g. `; rm -rf`).",
          remediation:
            "Avoid the shell: use `execFile`/`spawn` with the program and an array of arguments, so values are never parsed by a shell. Validate or allow-list any value that must reach a command.",
          location: locate(file, i),
          references: [
            "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/78.html",
          ],
        });
      }
    }
    return findings;
  },
};

/** `eval` and `new Function(...)` on anything but a literal. */
export const dangerousEval: Rule = {
  id: "dangerous-eval",
  category: "injection",
  title: "Use of eval / new Function",
  check(file: ScannedFile): Finding[] {
    const findings: Finding[] = [];
    for (let i = 0; i < file.lines.length; i++) {
      const line = file.lines[i]!;
      if (isLikelyComment(line)) continue;
      if (/\beval\s*\(/.test(line) || /\bnew\s+Function\s*\(/.test(line)) {
        findings.push({
          ruleId: this.id,
          severity: "high",
          confidence: "high",
          category: "injection",
          title: "Dynamic code execution via eval / new Function",
          description:
            "`eval` and `new Function` execute strings as code. If any part of the string is influenced by input, this is remote code execution.",
          remediation:
            "Remove `eval`/`new Function`. Parse data with `JSON.parse`, look values up in an object/map instead of evaluating them, and compute dynamic behaviour with real functions.",
          location: locate(file, i),
          references: ["https://cwe.mitre.org/data/definitions/95.html"],
        });
      }
    }
    return findings;
  },
};
