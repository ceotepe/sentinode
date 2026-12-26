import type { Severity } from "./types.js";

/**
 * Full configuration for the embedded monitor and dashboard. Everything is
 * optional: `resolveConfig` fills in safe defaults and lets environment
 * variables override, so a developer can flip behaviour per environment
 * without touching code.
 */
export interface SentinodeConfig {
  /**
   * Master switch. When false the middleware is a complete no-op and nothing
   * is scanned, served or scheduled. Overridden by `SENTINODE_ENABLED`.
   *
   * Default: enabled outside production, disabled in production (so shipping
   * the package to prod does nothing until you opt in).
   */
  enabled?: boolean;

  /** Static source analysis of your code. */
  scan?: {
    enabled?: boolean;
    /** Directory to scan. Default: `process.cwd()`. */
    root?: string;
    ignore?: string[];
    only?: string[];
    skip?: string[];
  };

  /**
   * Dynamic analysis of the running deployment ("the domain"). By default the
   * monitor probes its OWN origin — the host it is running inside — which is
   * the robust "give me an overview of my live system" check.
   */
  probe?: {
    enabled?: boolean;
    /**
     * Base URL to probe. When omitted the monitor probes its own origin,
     * discovered from the first incoming request (middleware) or from
     * `SENTINODE_SELF_URL`.
     */
    target?: string;
    paths?: string[];
    timeoutMs?: number;
    maxRequests?: number;
    only?: string[];
    skip?: string[];
    /**
     * Allow probing a non-local target. Probing your own production origin is
     * authorised by definition, so the monitor sets this for self-probes. Set
     * it explicitly only for a host you own.
     */
    allowRemote?: boolean;
  };

  /** The web dashboard where findings are viewed. */
  dashboard?: {
    enabled?: boolean;
    /** Mount path. Default `/_sentinode`. */
    path?: string;
    /**
     * Access token. Required to view the dashboard when `enabled` in
     * production — without it the dashboard refuses to render, because a
     * public list of your vulnerabilities is itself a vulnerability.
     * Overridden by `SENTINODE_TOKEN`.
     */
    token?: string;
    /**
     * Restrict the dashboard to local requests (loopback). Default true in
     * production, so it is reachable only via an SSH tunnel / localhost unless
     * you deliberately open it.
     */
    localOnly?: boolean;
  };

  /** Run a full scan automatically when the monitor starts. Default true. */
  runOnStart?: boolean;

  /**
   * Re-run the analysis on this interval (ms). 0 disables scheduling (default).
   * Useful in a long-running prod process to keep the overview fresh.
   */
  intervalMs?: number;

  /** Minimum severity that `exitCodeFor` / CI treats as a failure. */
  failOn?: Severity;

  /**
   * Path to a baseline file (see `sentinode scan --baseline`). When set, the
   * monitor hides findings already recorded in it, so the dashboard shows only
   * what is NEW — exactly like the CI gate. Overridden by `SENTINODE_BASELINE`.
   */
  baseline?: string;
}

/** Config with every field present, as the monitor actually uses it. */
export interface ResolvedConfig {
  enabled: boolean;
  isProduction: boolean;
  scan: { enabled: boolean; root: string; ignore: string[]; only: string[]; skip: string[] };
  probe: {
    enabled: boolean;
    target?: string;
    paths: string[];
    timeoutMs: number;
    maxRequests: number;
    only: string[];
    skip: string[];
    allowRemote: boolean;
  };
  dashboard: { enabled: boolean; path: string; token?: string; localOnly: boolean };
  runOnStart: boolean;
  intervalMs: number;
  failOn: Severity;
  baseline?: string;
}

function envBool(name: string): boolean | undefined {
  const v = process.env[name];
  if (v === undefined) return undefined;
  return v === "1" || v.toLowerCase() === "true" || v.toLowerCase() === "yes";
}

/** Merge user config with defaults and environment overrides. */
export function resolveConfig(input: SentinodeConfig = {}): ResolvedConfig {
  const isProduction = process.env.NODE_ENV === "production";

  // enabled: env wins, then explicit config, then "on unless prod".
  const enabledEnv = envBool("SENTINODE_ENABLED");
  const enabled = enabledEnv ?? input.enabled ?? !isProduction;

  const path = (input.dashboard?.path ?? "/_sentinode").replace(/\/+$/, "") || "/_sentinode";

  return {
    enabled,
    isProduction,
    scan: {
      enabled: input.scan?.enabled ?? true,
      root: input.scan?.root ?? process.cwd(),
      ignore: input.scan?.ignore ?? [],
      only: input.scan?.only ?? [],
      skip: input.scan?.skip ?? [],
    },
    probe: {
      enabled: input.probe?.enabled ?? true,
      target: input.probe?.target ?? process.env.SENTINODE_SELF_URL,
      paths: input.probe?.paths ?? ["/"],
      timeoutMs: input.probe?.timeoutMs ?? 5000,
      maxRequests: input.probe?.maxRequests ?? 30,
      only: input.probe?.only ?? [],
      skip: input.probe?.skip ?? [],
      // A self-probe of its own origin is authorised; env can also force it.
      allowRemote: input.probe?.allowRemote ?? envBool("SENTINODE_ALLOW_REMOTE") ?? true,
    },
    dashboard: {
      enabled: input.dashboard?.enabled ?? true,
      path,
      token: process.env.SENTINODE_TOKEN ?? input.dashboard?.token,
      localOnly: input.dashboard?.localOnly ?? isProduction,
    },
    runOnStart: input.runOnStart ?? true,
    intervalMs: input.intervalMs ?? 0,
    failOn: input.failOn ?? "high",
    baseline: process.env.SENTINODE_BASELINE ?? input.baseline,
  };
}
