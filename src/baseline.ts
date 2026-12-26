import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import type { Finding } from "./types.js";

/**
 * A baseline records the findings you have already seen and accepted, so a
 * later scan can report only what is NEW. Fingerprints ignore line numbers
 * (they hash the rule, the file/target and the offending snippet), so a finding
 * does not resurface just because code moved up or down.
 */
export interface BaselineFile {
  version: 1;
  tool: "sentinode";
  createdAt: string;
  /** Sorted, de-duplicated finding fingerprints. */
  fingerprints: string[];
}

/** Stable fingerprint for a finding, insensitive to line-number drift. */
export function fingerprint(f: Finding): string {
  const where = f.location ? f.location.file : (f.target ?? "");
  const snippet = f.location?.excerpt
    ? f.location.excerpt.replace(/\s+/g, " ").trim()
    : f.title;
  return createHash("sha1")
    .update(`${f.ruleId}\u0000${where}\u0000${snippet}`)
    .digest("hex")
    .slice(0, 16);
}

/** Write a baseline covering every given finding. Returns the count stored. */
export function writeBaseline(path: string, findings: Finding[]): number {
  const fingerprints = [...new Set(findings.map(fingerprint))].sort();
  const data: BaselineFile = {
    version: 1,
    tool: "sentinode",
    createdAt: new Date().toISOString(),
    fingerprints,
  };
  writeFileSync(path, JSON.stringify(data, null, 2) + "\n");
  return fingerprints.length;
}

/** Load a baseline's fingerprint set. Throws if the file is malformed. */
export function loadBaseline(path: string): Set<string> {
  const data = JSON.parse(readFileSync(path, "utf8")) as Partial<BaselineFile>;
  if (!Array.isArray(data.fingerprints)) {
    throw new Error(`Not a sentinode baseline file: ${path}`);
  }
  return new Set(data.fingerprints);
}

/** Drop findings already present in the baseline. */
export function applyBaseline(
  path: string,
  findings: Finding[],
): { kept: Finding[]; suppressed: number } {
  const base = loadBaseline(path);
  const kept = findings.filter((f) => !base.has(fingerprint(f)));
  return { kept, suppressed: findings.length - kept.length };
}

export { existsSync as baselineExists };
