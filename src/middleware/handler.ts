import type { Monitor } from "../monitor.js";
import { renderDashboard } from "../dashboard.js";
import { formatJson } from "../report/index.js";

/** Minimal request shape the core handler needs. */
export interface RequestInfo {
  method: string;
  /** Path without query string, e.g. `/_sentinode/api/report`. */
  pathname: string;
  /** `token` query parameter, if present. */
  queryToken?: string;
  /** `x-sentinode-token` header, if present. */
  headerToken?: string;
  /** Remote address, to enforce `localOnly`. */
  remoteAddress?: string;
  /** Scheme + host of the request, used to infer the self origin. */
  origin?: string;
}

/** What the handler asks the adapter to send. `null` means "not my route". */
export interface ResponseData {
  status: number;
  headers: Record<string, string>;
  body: string;
}

function isLocal(addr: string | undefined): boolean {
  if (!addr) return false;
  return (
    addr === "127.0.0.1" ||
    addr === "::1" ||
    addr === "::ffff:127.0.0.1" ||
    addr.startsWith("127.") ||
    addr === "localhost"
  );
}

function deny(status: number, message: string): ResponseData {
  return {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
    body: JSON.stringify({ error: message }),
  };
}

/**
 * Core request handler. Returns a response for the dashboard routes, or `null`
 * when the request is not ours (so the adapter calls `next()`).
 */
export async function handle(monitor: Monitor, req: RequestInfo): Promise<ResponseData | null> {
  if (!monitor.isEnabled()) return null;

  const cfg = monitor.config;
  if (!cfg.dashboard.enabled) return null;

  const base = cfg.dashboard.path;
  const p = req.pathname.replace(/\/+$/, "") || "/";
  const isBase = p === base;
  const isApiReport = p === base + "/api/report";
  const isApiRun = p === base + "/api/run";
  if (!isBase && !isApiReport && !isApiRun) return null;

  // Learn our own origin for self-probing.
  if (req.origin) monitor.setSelfOrigin(req.origin);

  // --- Access control -------------------------------------------------------
  if (cfg.dashboard.localOnly && !isLocal(req.remoteAddress)) {
    return deny(
      403,
      "sentinode dashboard is restricted to local requests (localOnly). Reach it over an SSH tunnel to localhost, or set dashboard.localOnly=false.",
    );
  }
  if (cfg.dashboard.token) {
    const provided = req.queryToken ?? req.headerToken;
    if (provided !== cfg.dashboard.token) {
      return deny(401, "Invalid or missing sentinode token.");
    }
  } else if (cfg.isProduction) {
    return deny(
      403,
      "sentinode dashboard needs a token in production. Set SENTINODE_TOKEN or dashboard.token.",
    );
  }

  // --- Routes ---------------------------------------------------------------
  const noStore = { "cache-control": "no-store" };

  if (isApiRun && req.method.toUpperCase() === "POST") {
    const report = await monitor.run();
    return {
      status: 200,
      headers: { "content-type": "application/json", ...noStore },
      body: formatJson(report),
    };
  }

  if (isApiReport) {
    const report = monitor.getReport() ?? (await monitor.run());
    return {
      status: 200,
      headers: { "content-type": "application/json", ...noStore },
      body: formatJson(report),
    };
  }

  if (isBase && req.method.toUpperCase() === "GET") {
    const report = monitor.getReport() ?? (await monitor.run());
    return {
      status: 200,
      headers: { "content-type": "text/html; charset=utf-8", ...noStore },
      body: renderDashboard(report, { path: base, token: cfg.dashboard.token }),
    };
  }

  return deny(405, "Method not allowed.");
}
