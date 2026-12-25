import { scan } from "./scanner.js";
import { probe } from "./runner.js";
import type { Finding, ScanResult } from "./types.js";
import { resolveConfig, type SentinodeConfig, type ResolvedConfig } from "./config.js";

/** The combined result the dashboard and API expose. */
export interface MonitorReport extends ScanResult {
  /** Which sources contributed. */
  modes: { scan: boolean; probe: boolean };
  /** The origin that was probed, if any. */
  probedOrigin?: string;
  /** Config-driven CI threshold, echoed for the dashboard. */
  failOn: ResolvedConfig["failOn"];
}

/**
 * An embedded monitor: runs the configured checks on demand (or on a schedule)
 * and caches the latest report. Framework-agnostic — the Express middleware is
 * a thin wrapper over this.
 */
export interface Monitor {
  readonly config: ResolvedConfig;
  /** True unless the master switch is off. */
  isEnabled(): boolean;
  /**
   * Tell the monitor the origin it is running inside (e.g. inferred from the
   * first request). Used as the default probe target.
   */
  setSelfOrigin(origin: string): void;
  /** Run every enabled check now and cache the report. */
  run(): Promise<MonitorReport>;
  /** The last cached report, or null if it has not run yet. */
  getReport(): MonitorReport | null;
  /** Start interval scheduling if configured. Safe to call once. */
  start(): void;
  /** Stop scheduling. */
  stop(): void;
}

export function createMonitor(input: SentinodeConfig = {}): Monitor {
  const config = resolveConfig(input);
  let report: MonitorReport | null = null;
  let selfOrigin: string | undefined = config.probe.target;
  let timer: ReturnType<typeof setInterval> | null = null;
  let running: Promise<MonitorReport> | null = null;

  async function runInternal(): Promise<MonitorReport> {
    const startedAt = new Date().toISOString();
    const findings: Finding[] = [];
    let scanned = 0;
    let probedOrigin: string | undefined;

    if (config.scan.enabled) {
      try {
        const r = scan({
          root: config.scan.root,
          ignore: config.scan.ignore,
          only: config.scan.only,
          skip: config.scan.skip,
        });
        findings.push(...r.findings);
        scanned += r.scanned;
      } catch {
        /* a failed scan must not break the monitor */
      }
    }

    const target = config.probe.target ?? selfOrigin;
    if (config.probe.enabled && target) {
      try {
        const r = await probe({
          baseUrl: target,
          paths: config.probe.paths,
          timeoutMs: config.probe.timeoutMs,
          maxRequests: config.probe.maxRequests,
          only: config.probe.only,
          skip: config.probe.skip,
          allowRemote: config.probe.allowRemote,
        });
        findings.push(...r.findings);
        scanned += r.scanned;
        probedOrigin = target.replace(/\/+$/, "");
      } catch {
        /* target unreachable / refused — leave probe findings empty */
      }
    }

    report = {
      findings,
      scanned,
      startedAt,
      finishedAt: new Date().toISOString(),
      modes: { scan: config.scan.enabled, probe: Boolean(config.probe.enabled && target) },
      probedOrigin,
      failOn: config.failOn,
    };
    return report;
  }

  return {
    config,
    isEnabled: () => config.enabled,
    setSelfOrigin(origin: string) {
      // Only adopt an inferred origin when no explicit target was configured.
      if (!config.probe.target) selfOrigin = origin.replace(/\/+$/, "");
    },
    async run() {
      if (!config.enabled) {
        return (report ??= emptyReport(config));
      }
      // Coalesce concurrent runs.
      if (running) return running;
      running = runInternal().finally(() => {
        running = null;
      });
      return running;
    },
    getReport: () => report,
    start() {
      if (!config.enabled) return;
      if (config.runOnStart && !report && !running) void this.run();
      if (config.intervalMs > 0 && !timer) {
        timer = setInterval(() => void this.run(), config.intervalMs);
        if (typeof timer.unref === "function") timer.unref();
      }
    },
    stop() {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
  };
}

function emptyReport(config: ResolvedConfig): MonitorReport {
  const now = new Date().toISOString();
  return {
    findings: [],
    scanned: 0,
    startedAt: now,
    finishedAt: now,
    modes: { scan: false, probe: false },
    failOn: config.failOn,
  };
}
