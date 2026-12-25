import { describe, it, expect } from "vitest";
import { scan } from "../src/scanner.js";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const exampleRoot = join(here, "..", "examples", "vulnerable-app");

describe("static scanner on the vulnerable example", () => {
  const result = scan({ root: exampleRoot });
  const ids = new Set(result.findings.map((f) => f.ruleId));

  it("scans the example file", () => {
    expect(result.scanned).toBeGreaterThan(0);
  });

  it("finds SQL injection", () => {
    expect(ids.has("sql-injection")).toBe(true);
  });

  it("finds command injection", () => {
    expect(ids.has("command-injection")).toBe(true);
  });

  it("finds the hard-coded secret", () => {
    expect(ids.has("hardcoded-secret")).toBe(true);
  });

  it("finds open CORS", () => {
    expect(ids.has("open-cors")).toBe(true);
  });

  it("reports project-level checks (no helmet, no rate limit, unbounded body)", () => {
    expect(ids.has("missing-security-headers")).toBe(true);
    expect(ids.has("missing-rate-limit")).toBe(true);
    expect(ids.has("unbounded-body")).toBe(true);
  });

  it("every finding has a severity and remediation", () => {
    for (const f of result.findings) {
      expect(f.severity).toBeTruthy();
      expect(f.remediation.length).toBeGreaterThan(0);
    }
  });
});

describe("rule filtering", () => {
  it("only runs the requested rule", () => {
    const result = scan({ root: exampleRoot, only: ["sql-injection"] });
    const ids = new Set(result.findings.map((f) => f.ruleId));
    expect(ids.has("sql-injection")).toBe(true);
    expect(ids.has("command-injection")).toBe(false);
  });

  it("skips a rule", () => {
    const result = scan({ root: exampleRoot, skip: ["sql-injection"] });
    const ids = new Set(result.findings.map((f) => f.ruleId));
    expect(ids.has("sql-injection")).toBe(false);
  });
});

