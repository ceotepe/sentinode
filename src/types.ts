/**
 * Core types shared by the static scanner and the dynamic probes.
 *
 * Everything in sentinode produces `Finding`s. A static rule and a dynamic
 * probe report the same shape, so a single reporter can render both.
 */

/** How serious a finding is. Drives exit codes and reporter colours. */
export type Severity = "info" | "low" | "medium" | "high" | "critical";

/** Confidence that a finding is a real problem and not a false positive. */
export type Confidence = "low" | "medium" | "high";

/** The broad class a finding belongs to. Used for grouping in reports. */
export type Category =
  | "injection"
  | "secrets"
  | "configuration"
  | "headers"
  | "auth"
  | "resilience"
  | "transport"
  | "dependencies"
  | "other";

/** Where in the source a static finding was seen. */
export interface SourceLocation {
  /** Path relative to the scanned root, using forward slashes. */
  file: string;
  /** 1-based line number. */
  line: number;
  /** 1-based column, when known. */
  column?: number;
  /** The offending source line, trimmed, for context in the report. */
  excerpt?: string;
}

/** A single thing worth a developer's attention. */
export interface Finding {
  /** Stable id of the rule or probe that produced this, e.g. `sql-injection`. */
  ruleId: string;
  severity: Severity;
  confidence: Confidence;
  category: Category;
  /** One-line summary, e.g. "SQL query built by string concatenation". */
  title: string;
  /** A few sentences: what was seen and why it matters. */
  description: string;
  /** Concrete, actionable fix advice. */
  remediation: string;
  /** Present for static findings. */
  location?: SourceLocation;
  /** Present for dynamic findings: the endpoint that was probed. */
  target?: string;
  /** Links to OWASP / CWE / docs. */
  references?: string[];
}

/** A static rule inspects one source file and emits findings. */
export interface Rule {
  id: string;
  category: Category;
  /** Human title shown in `--list-rules`. */
  title: string;
  /**
   * Inspect a single file. Rules are line/pattern based so they work on both
   * JavaScript and TypeScript without a full parser.
   */
  check(file: ScannedFile): Finding[];
}

/** A source file loaded for static scanning. */
export interface ScannedFile {
  /** Path relative to the scan root, forward slashes. */
  path: string;
  /** Absolute path on disk. */
  absolutePath: string;
  content: string;
  /** `content` split into lines, 0-indexed (line N is `lines[N-1]`). */
  lines: string[];
}

/** Options for a static scan. */
export interface ScanOptions {
  /** Directory to scan. */
  root: string;
  /** Glob-ish ignore fragments; a path containing any of these is skipped. */
  ignore?: string[];
  /** Only run rules whose id is in this list, when set. */
  only?: string[];
  /** Skip rules whose id is in this list. */
  skip?: string[];
}

/** A dynamic probe exercises a running HTTP target and emits findings. */
export interface Probe {
  id: string;
  category: Category;
  title: string;
  run(ctx: ProbeContext): Promise<Finding[]>;
}

/** Shared state handed to every dynamic probe. */
export interface ProbeContext {
  /** Base URL of the target, e.g. `http://localhost:3000`. No trailing slash. */
  baseUrl: string;
  /** Paths to exercise, e.g. `["/", "/api/users"]`. */
  paths: string[];
  /** Per-request timeout in ms. */
  timeoutMs: number;
  /**
   * Hard cap on the number of requests any single probe may send. Keeps the
   * resilience probe a bounded check, never a flood.
   */
  maxRequests: number;
  /** A fetch implementation (injected so it can be mocked in tests). */
  fetch: typeof fetch;
}

/** The outcome of a whole run (static, dynamic, or both). */
export interface ScanResult {
  findings: Finding[];
  /** Number of files scanned (static) or endpoints probed (dynamic). */
  scanned: number;
  startedAt: string;
  finishedAt: string;
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};
