import { describe, it, expect } from "vitest";
import { probe, assertSafeTarget } from "../src/runner.js";

/** Build a fake fetch returning a scripted response. */
function fakeFetch(handler: (url: string) => { status?: number; headers?: Record<string, string>; body?: string }) {
  return (async (input: string | URL | Request) => {
    const url = typeof input === "string" ? input : input.toString();
    const r = handler(url);
    return new Response(r.body ?? "", {
      status: r.status ?? 200,
      headers: r.headers ?? {},
    });
  }) as unknown as typeof fetch;
}

describe("assertSafeTarget", () => {
  it("allows localhost", () => {
    expect(() => assertSafeTarget("http://localhost:3000")).not.toThrow();
  });
  it("allows private ranges", () => {
    expect(() => assertSafeTarget("http://192.168.1.10")).not.toThrow();
  });
  it("refuses a public host without opt-in", () => {
    delete process.env.SENTINODE_ALLOW_REMOTE;
    expect(() => assertSafeTarget("https://example.com")).toThrow(/Refusing/);
  });
});

describe("security-headers probe", () => {
  it("flags missing headers", async () => {
    const result = await probe({
      baseUrl: "http://localhost:9999",
      only: ["security-headers"],
      fetch: fakeFetch(() => ({ headers: { "x-powered-by": "Express" } })),
    });
    const ids = result.findings.map((f) => f.ruleId);
    expect(ids).toContain("header-content-security-policy");
    expect(ids).toContain("header-x-powered-by");
  });

  it("passes when headers are present", async () => {
    const result = await probe({
      baseUrl: "http://localhost:9999",
      only: ["security-headers"],
      fetch: fakeFetch(() => ({
        headers: {
          "content-security-policy": "default-src 'self'",
          "x-content-type-options": "nosniff",
          "strict-transport-security": "max-age=63072000",
          "x-frame-options": "DENY",
        },
      })),
    });
    expect(result.findings).toHaveLength(0);
  });
});

describe("sql-injection probe", () => {
  it("flags a leaked DB error", async () => {
    const result = await probe({
      baseUrl: "http://localhost:9999",
      only: ["sql-injection-probe"],
      fetch: fakeFetch(() => ({
        status: 500,
        body: "Error: You have an error in your SQL syntax near ''",
      })),
    });
    expect(result.findings.some((f) => f.ruleId === "sql-injection-probe")).toBe(true);
    expect(result.findings[0]!.severity).toBe("critical");
  });

  it("stays quiet on a clean response", async () => {
    const result = await probe({
      baseUrl: "http://localhost:9999",
      only: ["sql-injection-probe"],
      fetch: fakeFetch(() => ({ status: 200, body: "[]" })),
    });
    expect(result.findings).toHaveLength(0);
  });
});

describe("rate-limit probe", () => {
  it("flags when no 429 ever appears", async () => {
    const result = await probe({
      baseUrl: "http://localhost:9999",
      only: ["rate-limit"],
      maxRequests: 10,
      fetch: fakeFetch(() => ({ status: 200 })),
    });
    expect(result.findings.some((f) => f.ruleId === "rate-limit")).toBe(true);
  });

  it("stays quiet when the server returns 429", async () => {
    let n = 0;
    const result = await probe({
      baseUrl: "http://localhost:9999",
      only: ["rate-limit"],
      maxRequests: 10,
      fetch: fakeFetch(() => ({ status: ++n > 3 ? 429 : 200 })),
    });
    expect(result.findings).toHaveLength(0);
  });
});
