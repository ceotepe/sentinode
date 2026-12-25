import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { createMonitor } from "../src/monitor.js";
import { handle, type RequestInfo } from "../src/middleware/handler.js";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const exampleRoot = join(here, "..", "examples", "vulnerable-app");

function fakeFetch() {
  return (async () =>
    new Response("[]", { status: 200, headers: { "x-powered-by": "Express" } })) as unknown as typeof fetch;
}

function req(partial: Partial<RequestInfo>): RequestInfo {
  return {
    method: "GET",
    pathname: "/_sentinode",
    remoteAddress: "127.0.0.1",
    ...partial,
  };
}

const ORIGINAL_ENV = { ...process.env };
afterEach(() => {
  process.env = { ...ORIGINAL_ENV };
});
beforeEach(() => {
  delete process.env.NODE_ENV;
  delete process.env.SENTINODE_ENABLED;
  delete process.env.SENTINODE_TOKEN;
});

describe("monitor.run", () => {
  it("combines static findings and probe findings", async () => {
    const m = createMonitor({
      scan: { root: exampleRoot },
      probe: { target: "http://localhost:9999" },
      dashboard: { enabled: false },
      runOnStart: false,
    });
    // Inject a fake fetch by monkeypatching global for this run.
    const orig = globalThis.fetch;
    globalThis.fetch = fakeFetch();
    try {
      const report = await m.run();
      const ids = new Set(report.findings.map((f) => f.ruleId));
      expect(ids.has("sql-injection")).toBe(true); // static
      expect(ids.has("header-content-security-policy")).toBe(true); // dynamic
      expect(report.modes).toEqual({ scan: true, probe: true });
      expect(report.probedOrigin).toBe("http://localhost:9999");
    } finally {
      globalThis.fetch = orig;
    }
  });

  it("probes the domain automatically once the origin is known", async () => {
    const m = createMonitor({
      scan: { root: exampleRoot },
      probe: { enabled: true }, // no target: learned from a request
      dashboard: { enabled: false },
      runOnStart: false,
    });
    const orig = globalThis.fetch;
    globalThis.fetch = fakeFetch();
    try {
      // First run before any request: code only, no probe.
      const first = await m.run();
      expect(first.modes.probe).toBe(false);
      expect(first.probedOrigin).toBeUndefined();

      // A request reveals the origin -> cached report is invalidated.
      m.setSelfOrigin("http://localhost:4610");
      expect(m.getReport()).toBeNull();

      // Next read includes the live-domain probe, with no manual re-run.
      const second = await m.run();
      expect(second.modes.probe).toBe(true);
      expect(second.probedOrigin).toBe("http://localhost:4610");
      expect(second.findings.some((f) => f.ruleId === "header-content-security-policy")).toBe(true);

      // A second request with the same origin does NOT invalidate again.
      m.setSelfOrigin("http://localhost:4610");
      expect(m.getReport()).not.toBeNull();
    } finally {
      globalThis.fetch = orig;
    }
  });

  it("is a no-op when disabled", async () => {
    const m = createMonitor({ enabled: false, runOnStart: false });
    expect(m.isEnabled()).toBe(false);
    const report = await m.run();
    expect(report.findings).toHaveLength(0);
  });

  it("SENTINODE_ENABLED=false overrides enabled:true", () => {
    process.env.SENTINODE_ENABLED = "false";
    const m = createMonitor({ enabled: true });
    expect(m.isEnabled()).toBe(false);
  });

  it("defaults to disabled in production", () => {
    process.env.NODE_ENV = "production";
    const m = createMonitor({});
    expect(m.isEnabled()).toBe(false);
  });
});

describe("dashboard handler", () => {
  it("returns null when disabled (passes through)", async () => {
    const m = createMonitor({ enabled: false, runOnStart: false });
    expect(await handle(m, req({}))).toBeNull();
  });

  it("returns null for unrelated paths", async () => {
    const m = createMonitor({ scan: { enabled: false }, probe: { enabled: false }, runOnStart: false });
    expect(await handle(m, req({ pathname: "/api/users" }))).toBeNull();
  });

  it("serves HTML on the base path in dev", async () => {
    const m = createMonitor({ scan: { root: exampleRoot }, probe: { enabled: false }, runOnStart: false });
    const res = await handle(m, req({ pathname: "/_sentinode" }));
    expect(res?.status).toBe(200);
    expect(res?.headers["content-type"]).toContain("text/html");
    expect(res?.body).toContain("sentinode");
  });

  it("serves JSON on /api/report", async () => {
    const m = createMonitor({ scan: { root: exampleRoot }, probe: { enabled: false }, runOnStart: false });
    const res = await handle(m, req({ pathname: "/_sentinode/api/report" }));
    expect(res?.status).toBe(200);
    const json = JSON.parse(res!.body);
    expect(json.tool).toBe("sentinode");
    expect(Array.isArray(json.findings)).toBe(true);
  });

  it("refuses without a token in production", async () => {
    process.env.NODE_ENV = "production";
    const m = createMonitor({ enabled: true, scan: { root: exampleRoot }, probe: { enabled: false }, runOnStart: false });
    const res = await handle(m, req({ pathname: "/_sentinode", remoteAddress: "127.0.0.1" }));
    expect(res?.status).toBe(403);
  });

  it("accepts a matching token in production", async () => {
    process.env.NODE_ENV = "production";
    const m = createMonitor({
      enabled: true,
      scan: { root: exampleRoot },
      probe: { enabled: false },
      dashboard: { token: "s3cr3t", localOnly: false },
      runOnStart: false,
    });
    const res = await handle(m, req({ pathname: "/_sentinode", queryToken: "s3cr3t" }));
    expect(res?.status).toBe(200);
  });

  it("enforces localOnly for non-local addresses", async () => {
    const m = createMonitor({
      enabled: true,
      scan: { root: exampleRoot },
      probe: { enabled: false },
      dashboard: { localOnly: true },
      runOnStart: false,
    });
    const res = await handle(m, req({ pathname: "/_sentinode", remoteAddress: "203.0.113.9" }));
    expect(res?.status).toBe(403);
  });
});
