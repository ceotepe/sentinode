import { describe, it, expect, afterEach } from "vitest";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmSync, existsSync, writeFileSync } from "node:fs";
import { fingerprint, writeBaseline, loadBaseline, applyBaseline } from "../src/baseline.js";
import type { Finding } from "../src/types.js";

function finding(over: Partial<Finding> = {}): Finding {
  return {
    ruleId: "sql-injection",
    severity: "critical",
    confidence: "high",
    category: "injection",
    title: "SQL query built by string concatenation",
    description: "d",
    remediation: "r",
    location: { file: "src/a.js", line: 10, excerpt: "db.query(`SELECT ... ${id}`)" },
    ...over,
  };
}

const paths: string[] = [];
function tmpPath(): string {
  const p = join(tmpdir(), `sentinode-baseline-${Math.random().toString(36).slice(2)}.json`);
  paths.push(p);
  return p;
}
afterEach(() => {
  for (const p of paths.splice(0)) if (existsSync(p)) rmSync(p);
});

describe("fingerprint", () => {
  it("is stable across line-number changes", () => {
    const a = finding({ location: { file: "src/a.js", line: 10, excerpt: "x ${id}" } });
    const b = finding({ location: { file: "src/a.js", line: 999, excerpt: "x ${id}" } });
    expect(fingerprint(a)).toBe(fingerprint(b));
  });

  it("differs when the file or snippet differs", () => {
    expect(fingerprint(finding())).not.toBe(
      fingerprint(finding({ location: { file: "src/b.js", line: 10, excerpt: "db.query(`SELECT ... ${id}`)" } })),
    );
  });
});

describe("write / apply baseline", () => {
  it("writes a baseline and suppresses known findings", () => {
    const p = tmpPath();
    const known = [finding(), finding({ ruleId: "command-injection", location: { file: "src/c.js", line: 1, excerpt: "exec(`${x}`)" } })];
    const n = writeBaseline(p, known);
    expect(n).toBe(2);
    expect(loadBaseline(p).size).toBe(2);

    // Same two findings (different line numbers) + one new finding.
    const current = [
      finding({ location: { file: "src/a.js", line: 42, excerpt: "db.query(`SELECT ... ${id}`)" } }),
      finding({ ruleId: "command-injection", location: { file: "src/c.js", line: 7, excerpt: "exec(`${x}`)" } }),
      finding({ ruleId: "open-cors", location: { file: "src/d.js", line: 3, excerpt: "origin: '*'" } }),
    ];
    const { kept, suppressed } = applyBaseline(p, current);
    expect(suppressed).toBe(2);
    expect(kept).toHaveLength(1);
    expect(kept[0]!.ruleId).toBe("open-cors");
  });

  it("de-duplicates fingerprints", () => {
    const p = tmpPath();
    expect(writeBaseline(p, [finding(), finding()])).toBe(1);
  });

  it("rejects a malformed baseline file", () => {
    const p = tmpPath();
    writeBaseline(p, [finding()]);
    // overwrite with junk
    writeFileSync(p, '{"nope":1}');
    expect(() => loadBaseline(p)).toThrow(/baseline/i);
  });
});
