import { createMonitor, type Monitor } from "../monitor.js";
import type { SentinodeConfig } from "../config.js";
import { handle, type RequestInfo } from "./handler.js";

/**
 * Minimal structural types for an Express-style req/res/next, so this file does
 * not need `@types/express` as a runtime dependency.
 */
interface ExpressReq {
  method: string;
  path?: string;
  url: string;
  originalUrl?: string;
  query?: Record<string, unknown>;
  headers: Record<string, string | string[] | undefined>;
  protocol?: string;
  get?(name: string): string | undefined;
  socket?: { remoteAddress?: string };
  ip?: string;
}
interface ExpressRes {
  statusCode: number;
  setHeader(name: string, value: string): void;
  end(body?: string): void;
}
type Next = (err?: unknown) => void;

export interface ExpressMiddleware {
  (req: ExpressReq, res: ExpressRes, next: Next): void;
  /** The underlying monitor, for programmatic access (getReport, run, stop). */
  monitor: Monitor;
}

function firstHeader(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v[0] : v;
}

/**
 * Express/Connect middleware that serves the sentinode dashboard and runs the
 * configured checks. When disabled it is a pure pass-through.
 *
 * @example
 * import express from "express";
 * import { sentinode } from "@ceo_tepe/sentinode/express";
 * const app = express();
 * app.use(sentinode({ dashboard: { token: process.env.SENTINODE_TOKEN } }));
 */
export function sentinode(config: SentinodeConfig = {}): ExpressMiddleware {
  const monitor = createMonitor(config);
  monitor.start();

  const mw = ((req: ExpressReq, res: ExpressRes, next: Next): void => {
    const pathname = (req.path ?? req.url.split("?")[0] ?? "/") || "/";
    const host = req.get?.("host") ?? firstHeader(req.headers["host"]);
    const proto = req.protocol ?? (firstHeader(req.headers["x-forwarded-proto"]) || "http");

    const info: RequestInfo = {
      method: req.method,
      pathname,
      queryToken: typeof req.query?.token === "string" ? (req.query.token as string) : undefined,
      headerToken: firstHeader(req.headers["x-sentinode-token"]),
      remoteAddress: req.ip ?? req.socket?.remoteAddress,
      origin: host ? `${proto}://${host}` : undefined,
    };

    handle(monitor, info).then(
      (result) => {
        if (!result) {
          next();
          return;
        }
        res.statusCode = result.status;
        for (const [k, v] of Object.entries(result.headers)) res.setHeader(k, v);
        res.end(result.body);
      },
      (err) => next(err),
    );
  }) as ExpressMiddleware;

  mw.monitor = monitor;
  return mw;
}

export default sentinode;
