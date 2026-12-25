import type { Finding, Probe, ProbeContext, ScanResult } from "./types.js";
import { allProbes } from "./probes/index.js";

export interface ProbeRunOptions {
  /** Base URL, e.g. `http://localhost:3000`. A trailing slash is trimmed. */
  baseUrl: string;
  /** Endpoints to exercise. Defaults to `["/"]`. */
  paths?: string[];
  timeoutMs?: number;
  /** Hard cap per probe. Keeps the burst check bounded. Default 30. */
  maxRequests?: number;
  only?: string[];
  skip?: string[];
  /**
   * Allow a non-local target. Set this only when you are authorised to test the
   * host — e.g. the monitor probing the very origin it is running inside. It is
   * the programmatic equivalent of `SENTINODE_ALLOW_REMOTE=1`.
   */
  allowRemote?: boolean;
  /** Injected for tests. Defaults to global `fetch`. */
  fetch?: typeof fetch;
}

/**
 * Only operate against hosts the caller clearly controls. This refuses to point
 * the probes at an arbitrary third party by accident. Override by passing an
 * explicit allow via `SENTINODE_ALLOW_REMOTE=1` in the environment — still your
 * responsibility to only test systems you own.
 */
export function assertSafeTarget(baseUrl: string, allowRemote = false): void {
  let host: string;
  try {
    host = new URL(baseUrl).hostname;
  } catch {
    throw new Error(`Invalid target URL: ${baseUrl}`);
  }
  const isLocal =
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".test") ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host);

  if (!isLocal && !allowRemote && process.env.SENTINODE_ALLOW_REMOTE !== "1") {
    throw new Error(
      `Refusing to probe non-local target "${host}". sentinode is for testing your OWN apps. ` +
        `For a staging host you control, set SENTINODE_ALLOW_REMOTE=1 to confirm you are authorised.`,
    );
  }
}

function pick(probes: Probe[], only?: string[], skip?: string[]): Probe[] {
  let out = probes;
  if (only?.length) {
    const set = new Set(only);
    out = out.filter((p) => set.has(p.id) || set.has(p.category));
  }
  if (skip?.length) {
    const set = new Set(skip);
    out = out.filter((p) => !set.has(p.id) && !set.has(p.category));
  }
  return out;
}

/** Run the dynamic probes against a running target. */
export async function probe(options: ProbeRunOptions): Promise<ScanResult> {
  const startedAt = new Date().toISOString();
  const baseUrl = options.baseUrl.replace(/\/+$/, "");
  assertSafeTarget(baseUrl, options.allowRemote);

  const ctx: ProbeContext = {
    baseUrl,
    paths: options.paths?.length ? options.paths : ["/"],
    timeoutMs: options.timeoutMs ?? 5000,
    maxRequests: options.maxRequests ?? 30,
    fetch: options.fetch ?? fetch,
  };

  const probes = pick(allProbes, options.only, options.skip);
  const findings: Finding[] = [];
  for (const p of probes) {
    try {
      findings.push(...(await p.run(ctx)));
    } catch {
      // A probe must never crash the whole run.
    }
  }

  return {
    findings,
    scanned: ctx.paths.length,
    startedAt,
    finishedAt: new Date().toISOString(),
  };
}
