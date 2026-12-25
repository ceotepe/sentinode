import type { Finding, ScannedFile, SourceLocation } from "../types.js";

/** Build a SourceLocation for a 0-indexed line within a file. */
export function locate(
  file: ScannedFile,
  lineIndex: number,
  column?: number,
): SourceLocation {
  return {
    file: file.path,
    line: lineIndex + 1,
    column,
    excerpt: file.lines[lineIndex]?.trim().slice(0, 200),
  };
}

/**
 * Lines that are pure comments or inside obvious block comments are skipped by
 * most pattern rules: flagging a commented-out example is noise. This is a
 * cheap heuristic, not a real tokenizer.
 */
export function isLikelyComment(line: string): boolean {
  const t = line.trim();
  return t.startsWith("//") || t.startsWith("*") || t.startsWith("/*");
}

/**
 * Run a per-line regex over a file and turn each match into a Finding using the
 * supplied builder. Comment lines are skipped unless `includeComments` is set.
 */
export function scanLines(
  file: ScannedFile,
  pattern: RegExp,
  build: (file: ScannedFile, lineIndex: number, match: RegExpExecArray) => Finding,
  includeComments = false,
): Finding[] {
  const findings: Finding[] = [];
  for (let i = 0; i < file.lines.length; i++) {
    const line = file.lines[i]!;
    if (!includeComments && isLikelyComment(line)) continue;
    // Fresh regex state per line for global patterns.
    const re = new RegExp(pattern.source, pattern.flags.replace("g", ""));
    const match = re.exec(line);
    if (match) findings.push(build(file, i, match));
  }
  return findings;
}
