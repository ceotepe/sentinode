import { describe, it, expect } from "vitest";
import { sqlInjection, commandInjection, hardcodedSecret, insecureCookie } from "../src/rules/index.js";
import type { ScannedFile } from "../src/types.js";

function fileOf(content: string, path = "x.ts"): ScannedFile {
  return { path, absolutePath: "/" + path, content, lines: content.split("\n") };
}

const CP_IMPORT = `import { exec, execSync } from "node:child_process";\n`;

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

  it("flags $queryRawUnsafe with interpolation", () => {
    const f = sqlInjection.check(
      fileOf('prisma.$queryRawUnsafe(`SELECT ${col} AS k FROM t WHERE a = $1`, id);'),
    );
    expect(f).toHaveLength(1);
  });

  // --- regression: real false positives seen on urpoint-commercial ----------
  it("does NOT flag a Prisma tagged $queryRaw template (parameterised, safe)", () => {
    const f = sqlInjection.check(
      fileOf('await tx.$queryRaw`SELECT id FROM "User" WHERE id = ${userId} FOR UPDATE`;'),
    );
    expect(f).toHaveLength(0);
  });

  it("does NOT flag a REST URL with update/delete in the path", () => {
    const f = sqlInjection.check(
      fileOf("await axiosInstance.put(`${endpoints.account.update}/${accountId}`, data);"),
    );
    expect(f).toHaveLength(0);
  });

  it("does NOT flag UI text that merely contains a SQL word", () => {
    expect(sqlInjection.check(fileOf("const label = `From ${a} to ${b}`;"))).toHaveLength(0);
    expect(
      sqlInjection.check(fileOf("content={`Are you sure want to delete ${name}?`}")),
    ).toHaveLength(0);
    expect(sqlInjection.check(fileOf("throw new Error(`Failed to fetch from ${url}`);"))).toHaveLength(0);
    // "Select a location" starts with SELECT but is prose in a quoted string.
    expect(sqlInjection.check(fileOf("title={t('Select a location')}"))).toHaveLength(0);
  });

  it("does NOT flag a constant or parameterised $queryRawUnsafe call", () => {
    expect(
      sqlInjection.check(fileOf('await tx.$executeRawUnsafe("SET TRANSACTION READ ONLY");')),
    ).toHaveLength(0);
    expect(
      sqlInjection.check(
        fileOf('await db.$queryRawUnsafe("SELECT 1 FROM pg_database WHERE datname = $1", name);'),
      ),
    ).toHaveLength(0);
  });
});

describe("command-injection rule", () => {
  it("flags execSync with interpolation when child_process is imported", () => {
    const f = commandInjection.check(fileOf(CP_IMPORT + "execSync(`ping ${host}`);"));
    expect(f).toHaveLength(1);
  });

  it("does NOT flag execFile with an argument array", () => {
    const f = commandInjection.check(fileOf(CP_IMPORT + 'execFile("ping", ["-c", "1", host]);'));
    expect(f).toHaveLength(0);
  });

  // --- regression: RegExp.exec is not child_process.exec --------------------
  it("does NOT flag RegExp.prototype.exec in a file without child_process", () => {
    const f = commandInjection.check(
      fileOf("const name = new RegExp(`r=\"${row}\"`).exec(xml)?.[1];"),
    );
    expect(f).toHaveLength(0);
  });

  it("does NOT flag a bare .exec method call", () => {
    const f = commandInjection.check(fileOf(CP_IMPORT + "const m = /id=(\\d+)/.exec(`q=${id}`);"));
    expect(f).toHaveLength(0);
  });
});

describe("insecure-cookie rule", () => {
  it("does NOT flag a cookie with httpOnly across multiple lines", () => {
    const f = insecureCookie.check(
      fileOf(
        [
          '.cookie("accessToken", token, {',
          "  httpOnly: true,",
          '  secure: process.env.NODE_ENV === "production",',
          '  sameSite: "strict",',
          "})",
        ].join("\n"),
      ),
    );
    expect(f).toHaveLength(0);
  });

  it("flags a cookie set without httpOnly", () => {
    const f = insecureCookie.check(
      fileOf(['res.cookie("sid", token, {', '  sameSite: "lax",', "})"].join("\n")),
    );
    expect(f).toHaveLength(1);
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

  it("skips an inline password in a test file", () => {
    const f = hardcodedSecret.check(
      fileOf('const password = "hunter2pass";', "test/auth.db.test.mjs"),
    );
    expect(f).toHaveLength(0);
  });

  it("still flags a real key SHAPE even in a test file", () => {
    const f = hardcodedSecret.check(
      fileOf('const k = "sk_live_0123456789abcdefghij";', "test/pay.test.mjs"),
    );
    expect(f.length).toBeGreaterThan(0);
  });
});
