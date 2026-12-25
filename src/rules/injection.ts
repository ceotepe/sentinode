import type { Rule, Finding, ScannedFile } from "../types.js";
import { locate, isLikelyComment } from "./helpers.js";

/** 1-based line number of a character offset within `content`. */
function lineAt(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content[i] === "\n") line++;
  }
  return line;
}

/**
 * SQL injection, tuned for a low false-positive rate on real code.
 *
 * It flags only genuine raw-SQL sinks that mix in a value:
 *   - a string/template that STARTS with a SQL verb (SELECT/INSERT/UPDATE/…)
 *     and contains a second SQL clause (FROM/WHERE/SET/VALUES/…) together with
 *     an interpolation `${…}` or `+` concatenation, or
 *   - an explicit `$queryRawUnsafe` / `$executeRawUnsafe` call with a dynamic
 *     string.
 *
 * It deliberately does NOT flag:
 *   - Prisma TAGGED templates ``$queryRaw`…` `` / ``Prisma.sql`…` `` — those are
 *     parameterised and safe (only the `…Unsafe` variants are dangerous);
 *   - REST URLs like ``axios.put(`${api.update}/${id}`)`` — the words
 *     "update"/"delete"/"from" in a path are not SQL;
 *   - UI text like `` `From ${a} to ${b}` `` — a lone SQL word in prose.
 */
const SQL_START = "(SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE|WITH)";
const SQL_CLAUSE = "(FROM|WHERE|SET|VALUES|JOIN|INTO|HAVING|RETURNING|GROUP\\s+BY|ORDER\\s+BY|ON)";

// A TEMPLATE literal (backtick) that is not a tagged template ((?<![\w$])
// excludes `$queryRaw`/`sql` tags), starts with a SQL verb, then holds a SQL
// clause and an interpolation — all WITHIN the one template (`[^`]` never
// crosses the closing backtick, so it can't drift into unrelated code).
const INTERP_SQL = new RegExp(
  "(?<![\\w$])`\\s*" + SQL_START + "\\b[^`]*?\\b" + SQL_CLAUSE + "\\b[^`]*?\\$\\{",
  "gi",
);
// Classic concatenation: "SELECT … FROM …" + variable. `[^+]` keeps the match
// inside one concatenation segment (and tolerates quotes nested in the SQL).
const CONCAT_SQL = new RegExp(
  "[`\"']\\s*" + SQL_START + "\\b[^+]{0,300}?\\b" + SQL_CLAUSE + "\\b[^+]{0,200}?[`\"']\\s*\\+\\s*[A-Za-z_$]",
  "gi",
);
// Explicit unsafe raw call whose string ARGUMENT is dynamic — bounded to the
// argument (a template with `${`, or a quoted string immediately concatenated),
// so a constant like `$executeRawUnsafe("SET …")` or a parameterised `$1` call
// is never flagged.
const UNSAFE_RAW = /\$(?:queryRaw|executeRaw)Unsafe\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+\s*[A-Za-z_$])/g;

export const sqlInjection: Rule = {
  id: "sql-injection",
  category: "injection",
  title: "SQL query built from untrusted input",
  check(file: ScannedFile): Finding[] {
    const findings: Finding[] = [];
    const seen = new Set<number>();
    const { content } = file;

    const add = (index: number, confidence: Finding["confidence"]): void => {
      const line = lineAt(content, index);
      if (seen.has(line)) return;
      seen.add(line);
      findings.push({
        ruleId: this.id,
        severity: "critical",
        confidence,
        category: "injection",
        title: "SQL query built by string concatenation or interpolation",
        description:
          "A raw SQL statement mixes a value into its text by `${}` interpolation or `+` concatenation. If any part comes from a request, an attacker can change the query (SQL injection).",
        remediation:
          "Use parameterised queries: pass values separately (e.g. `db.query('SELECT * FROM users WHERE id = $1', [id])`), use a tagged ``$queryRaw`…` `` / ``Prisma.sql`…` `` which parameterises for you, and treat `$queryRawUnsafe` input as hostile.",
        location: { file: file.path, line, excerpt: file.lines[line - 1]?.trim().slice(0, 200) },
        references: [
          "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
          "https://cwe.mitre.org/data/definitions/89.html",
        ],
      });
    };

    for (const re of [UNSAFE_RAW, INTERP_SQL, CONCAT_SQL]) {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(content))) {
        add(m.index, re === INTERP_SQL ? "medium" : "high");
        if (m.index === re.lastIndex) re.lastIndex++; // guard against zero-width
      }
    }
    return findings;
  },
};

/**
 * Shell execution with a concatenated/interpolated command string. `exec` and
 * `execSync` run through a shell, so untrusted input becomes command injection.
 *
 * Matches only a bare `exec(` / `execSync(` call — never `.exec(`, which is the
 * unrelated `RegExp.prototype.exec` / `String` method — and requires the file
 * to actually pull in `child_process`, so a regex `.exec` in an XML parser is
 * never mistaken for a shell call.
 */
export const commandInjection: Rule = {
  id: "command-injection",
  category: "injection",
  title: "Shell command built from untrusted input",
  check(file: ScannedFile): Finding[] {
    const usesChildProcess =
      /require\(\s*["'`](?:node:)?child_process["'`]\s*\)|from\s+["'`](?:node:)?child_process["'`]/.test(file.content);
    if (!usesChildProcess) return [];

    const findings: Finding[] = [];
    // `exec`/`execSync` not preceded by `.` or a word char (so not `.exec`).
    const call = /(?<![.\w])(exec|execSync)\s*\(/;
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
