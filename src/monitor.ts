import { scan } from "./scanner.js";
import { probe } from "./runner.js";
import { loadBaseline, fingerprint } from "./baseline.js";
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
  /** How many findings were hidden because they are in the baseline. */
  suppressed?: number;
  /** The baseline file in effect, if any. */
  baseline?: string;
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
  // The origin the last run actually tried to probe (success or failure). Used
  // to re-run exactly once when the self origin first becomes known.
  let probedOriginUsed: string | undefined;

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
    // Record the probe attempt up-front so setSelfOrigin never schedules a
    // second refresh for an origin we have already worked on.
    if (config.probe.enabled && target) probedOriginUsed = target.replace(/\/+$/, "");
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

    // Baseline: hide findings already recorded, so the dashboard mirrors the CI
    // gate and shows only what is new. A missing/invalid file hides nothing.
    let kept = findings;
    let suppressed = 0;
    if (config.baseline) {
      try {
        const base = loadBaseline(config.baseline);
        kept = findings.filter((f) => !base.has(fingerprint(f)));
        suppressed = findings.length - kept.length;
      } catch {
        /* no or invalid baseline file: show everything */
      }
    }

    report = {
      findings: kept,
      scanned,
      startedAt,
      finishedAt: new Date().toISOString(),
      modes: { scan: config.scan.enabled, probe: Boolean(config.probe.enabled && target) },
      probedOrigin,
      failOn: config.failOn,
      suppressed,
      baseline: config.baseline,
    };
    return report;
  }

  return {
    config,
    isEnabled: () => config.enabled,
    setSelfOrigin(origin: string) {
      // An explicit target always wins over an inferred origin.
      if (config.probe.target) return;
      const normalized = origin.replace(/\/+$/, "");
      if (normalized === selfOrigin) return;
      selfOrigin = normalized;
      // First time the origin is known (or it changed): if a report already
      // exists but did not yet probe this origin, drop it so the next read
      // triggers a fresh run that now includes the live-domain analysis — no
      // manual "Re-run" needed. Done once per origin (guarded by
      // probedOriginUsed), so it never loops on every request.
      if (
        config.enabled &&
        config.probe.enabled &&
        report &&
        probedOriginUsed !== normalized &&
        !running
      ) {
        report = null;
      }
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
