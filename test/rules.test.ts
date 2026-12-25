import { describe, it, expect } from "vitest";
import { sqlInjection, commandInjection, hardcodedSecret } from "../src/rules/index.js";
import type { ScannedFile } from "../src/types.js";

function fileOf(content: string, path = "x.ts"): ScannedFile {
  return { path, absolutePath: "/" + path, content, lines: content.split("\n") };
}

describe("sql-injection rule", () => {
  it("flags concatenation", () => {
    const f = sqlInjection.check(fileOf(`const q = "SELECT * FROM users WHERE id = " + id;`));
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe("critical");
  });

  it("flags template interpolation", () => {
    const f = sqlInjection.check(fileOf("const q = `SELECT * FROM t WHERE n = ${name}`;"));
    expect(f).toHaveLength(1);
  });

  it("does NOT flag a parameterised query", () => {
    const f = sqlInjection.check(
      fileOf(`db.query("SELECT * FROM users WHERE id = $1", [id]);`),
    );
    expect(f).toHaveLength(0);
  });

  it("does NOT flag a constant template literal", () => {
    const f = sqlInjection.check(fileOf("const q = `SELECT * FROM users`;"));
    expect(f).toHaveLength(0);
  });
});

describe("command-injection rule", () => {
  it("flags execSync with interpolation", () => {
    const f = commandInjection.check(fileOf("execSync(`ping ${host}`);"));
    expect(f).toHaveLength(1);
  });

  it("does NOT flag execFile with an argument array", () => {
    const f = commandInjection.check(fileOf('execFile("ping", ["-c", "1", host]);'));
    expect(f).toHaveLength(0);
  });
});

describe("hardcoded-secret rule", () => {
  it("flags a Stripe live key", () => {
    const f = hardcodedSecret.check(fileOf('const k = "sk_live_0123456789abcdefghij";'));
    expect(f.length).toBeGreaterThan(0);
  });

  it("ignores process.env placeholders", () => {
    const f = hardcodedSecret.check(fileOf('const password = process.env.PASSWORD;'));
    expect(f).toHaveLength(0);
  });

  it("ignores obvious placeholders", () => {
    const f = hardcodedSecret.check(fileOf('const api_key = "changeme";'));
    expect(f).toHaveLength(0);
  });
});
