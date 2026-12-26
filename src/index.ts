/**
 * sentinode — a developer-friendly security scanner for Node.js apps.
 *
 * Two modes:
 *   - `scan()`   static analysis of your source code (no app running needed)
 *   - `probe()`  safe, bounded dynamic checks against your own running app
 *
 * Both return a `ScanResult` of `Finding`s that you can render with the
 * reporters, or inspect programmatically.
 */

export { scan, collectFiles } from "./scanner.js";
export { probe, assertSafeTarget, type ProbeRunOptions } from "./runner.js";
export { allRules } from "./rules/index.js";
export { allProbes } from "./probes/index.js";

// Embedded monitor, configuration and dashboard.
export { createMonitor, type Monitor, type MonitorReport } from "./monitor.js";
export {
  resolveConfig,
  type SentinodeConfig,
  type ResolvedConfig,
} from "./config.js";
export { renderDashboard, type DashboardOptions } from "./dashboard.js";
export {
  fingerprint,
  writeBaseline,
  loadBaseline,
  applyBaseline,
  type BaselineFile,
} from "./baseline.js";
export {
  handle,
  type RequestInfo,
  type ResponseData,
} from "./middleware/handler.js";
export { sentinode, type ExpressMiddleware } from "./middleware/express.js";
export {
  formatConsole,
  formatJson,
  formatSarif,
  exitCodeFor,
  sortFindings,
  countBySeverity,
  type ReportOptions,
} from "./report/index.js";

export type {
  Finding,
  Rule,
  Probe,
  Severity,
  Confidence,
  Category,
  ScanOptions,
  ScanResult,
  ScannedFile,
  SourceLocation,
  ProbeContext,
} from "./types.js";
