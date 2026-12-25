import type { ProbeContext } from "../types.js";

export interface ProbeResponse {
  status: number;
  headers: Headers;
  body: string;
  ok: boolean;
  /** True when the request failed to complete (network/timeout). */
  errored: boolean;
}

/**
 * A single GET with a timeout. Never throws: a failed request comes back with
 * `errored: true` so probes can treat "target unreachable" as data.
 */
export async function get(
  ctx: ProbeContext,
  path: string,
  init?: RequestInit,
): Promise<ProbeResponse> {
  const url = path.startsWith("http") ? path : ctx.baseUrl + path;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), ctx.timeoutMs);
  try {
    const res = await ctx.fetch(url, { ...init, signal: ac.signal, redirect: "manual" });
    let body = "";
    try {
      body = (await res.text()).slice(0, 20_000);
    } catch {
      /* body not readable */
    }
    return { status: res.status, headers: res.headers, body, ok: res.ok, errored: false };
  } catch {
    return { status: 0, headers: new Headers(), body: "", ok: false, errored: true };
  } finally {
    clearTimeout(timer);
  }
}

/** Signs that a database error leaked into a response body. */
export const DB_ERROR_SIGNATURES: RegExp[] = [
  /SQL syntax.*MySQL/i,
  /you have an error in your sql syntax/i,
  /unterminated quoted string/i,
  /pg_query|PG::|PostgreSQL.*ERROR/i,
  /SQLITE_ERROR|sqlite3\./i,
  /ORA-\d{5}/,
  /SqlException|SQLServer|ODBC SQL/i,
  /Microsoft OLE DB Provider for SQL Server/i,
];

/** Signs that a server stack trace / internals leaked into a response. */
export const STACK_SIGNATURES: RegExp[] = [
  /at\s+\S+\s+\(.*:\d+:\d+\)/, // node stack frame
  /Error:\s.+\n\s+at\s/, // error + frame
  /\/node_modules\//,
  /ENOENT|ECONNREFUSED|ETIMEDOUT/,
];
