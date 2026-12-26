import type { Finding, Severity } from "./types.js";
import type { MonitorReport } from "./monitor.js";
import { sortFindings, countBySeverity } from "./report/index.js";

const SEV_COLOR: Record<Severity, string> = {
  critical: "#b4009e",
  high: "#e5484d",
  medium: "#f5a623",
  low: "#3b82f6",
  info: "#8b8b8b",
};

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function findingCard(f: Finding): string {
  const where = f.location
    ? `${esc(f.location.file)}:${f.location.line}`
    : f.target
      ? esc(f.target)
      : "";
  const excerpt = f.location?.excerpt ? `<pre class="excerpt">${esc(f.location.excerpt)}</pre>` : "";
  const refs = (f.references ?? [])
    .map((r) => `<a href="${esc(r)}" target="_blank" rel="noopener">${esc(new URL(r).hostname)}</a>`)
    .join(" · ");
  return `
  <details class="finding" data-sev="${f.severity}">
    <summary>
      <span class="badge" style="background:${SEV_COLOR[f.severity]}">${f.severity}</span>
      <span class="title">${esc(f.title)}</span>
      <span class="where">${where}</span>
      <span class="rule">${esc(f.ruleId)}</span>
    </summary>
    <div class="body">
      <p>${esc(f.description)}</p>
      ${excerpt}
      <p class="fix"><strong>Fix:</strong> ${esc(f.remediation)}</p>
      ${refs ? `<p class="refs">See: ${refs}</p>` : ""}
    </div>
  </details>`;
}

export interface DashboardOptions {
  /** Mount path, e.g. `/_sentinode`. Used to build API URLs. */
  path: string;
  /** Token to include in API calls from the page, if configured. */
  token?: string;
}

/** Render the full dashboard HTML for a report. */
export function renderDashboard(report: MonitorReport, options: DashboardOptions): string {
  const findings = sortFindings(report.findings);
  const counts = countBySeverity(findings);
  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  const tokenQuery = options.token ? `?token=${encodeURIComponent(options.token)}` : "";

  const chips = order
    .map(
      (s) =>
        `<span class="chip" style="--c:${SEV_COLOR[s]}"><b>${counts[s]}</b> ${s}</span>`,
    )
    .join("");

  const suppressed = report.suppressed ?? 0;
  const baselineNote = suppressed > 0
    ? ` · <span class="baseline">${suppressed} known hidden via baseline</span>`
    : "";

  const emptyMsg = suppressed > 0 ? "✓ No new findings." : "✓ No findings.";
  const body =
    findings.length === 0
      ? `<div class="empty">${emptyMsg} ${report.modes.scan ? "Code scanned" : ""}${
          report.modes.probe ? ` · ${esc(report.probedOrigin ?? "")} probed` : ""
        }.</div>`
      : findings.map(findingCard).join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>sentinode — security overview</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body { margin:0; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
    background:#0f1115; color:#e8e8ea; }
  header { padding:20px 24px; border-bottom:1px solid #262a33; display:flex; flex-wrap:wrap;
    gap:12px 20px; align-items:center; }
  h1 { font-size:18px; margin:0; letter-spacing:.3px; }
  h1 .dot { color:#3ddc84; }
  .meta { color:#9aa0ab; font-size:12px; }
  .meta .baseline { color:#9fe6bf; }
  .chips { display:flex; gap:8px; flex-wrap:wrap; margin-left:auto; }
  .chip { border:1px solid var(--c); color:var(--c); border-radius:999px; padding:2px 10px; font-size:12px; }
  .chip b { color:inherit; }
  main { padding:16px 24px 48px; max-width:1000px; }
  button { background:#1b2430; color:#e8e8ea; border:1px solid #2d3542; border-radius:8px;
    padding:7px 14px; cursor:pointer; font-size:13px; }
  button:hover { border-color:#3ddc84; }
  .toolbar { display:flex; gap:10px; align-items:center; margin:16px 0; }
  .finding { border:1px solid #262a33; border-radius:10px; margin:8px 0; background:#151922; overflow:hidden; }
  .finding summary { list-style:none; cursor:pointer; padding:12px 14px; display:flex; gap:10px;
    align-items:center; flex-wrap:wrap; }
  .finding summary::-webkit-details-marker { display:none; }
  .badge { text-transform:uppercase; font-size:10px; font-weight:700; letter-spacing:.5px;
    color:#fff; padding:2px 8px; border-radius:6px; }
  .title { font-weight:600; }
  .where { color:#9aa0ab; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }
  .rule { margin-left:auto; color:#6b7280; font-size:11px; font-family:ui-monospace,monospace; }
  .body { padding:0 14px 14px; color:#c7ccd4; }
  .excerpt { background:#0b0e13; border:1px solid #20242d; border-radius:6px; padding:8px 10px;
    overflow:auto; font-family:ui-monospace,monospace; font-size:12px; color:#dfe3ea; }
  .fix { color:#9fe6bf; }
  .refs a { color:#7aa2f7; }
  .empty { padding:40px; text-align:center; color:#3ddc84; font-size:16px;
    border:1px dashed #2d3542; border-radius:12px; }
  .note { margin-top:28px; padding:14px 16px; border:1px solid #262a33; border-radius:10px;
    background:#12151c; color:#9aa0ab; font-size:12px; }
  code { background:#0b0e13; border:1px solid #20242d; border-radius:4px; padding:1px 5px;
    font-family:ui-monospace,monospace; }
</style>
</head>
<body>
<header>
  <h1><span class="dot">●</span> sentinode</h1>
  <span class="meta">
    ${report.modes.scan ? "code scanned" : "scan off"}${
      report.modes.probe ? ` · probed <code>${esc(report.probedOrigin ?? "")}</code>` : ""
    } · ${report.scanned} items${baselineNote} · ${esc(report.finishedAt.replace("T", " ").slice(0, 19))} UTC
  </span>
  <div class="chips">${chips}</div>
</header>
<main>
  <div class="toolbar">
    <button id="rerun">↻ Re-run analysis</button>
    <span class="meta" id="status"></span>
  </div>
  <div id="findings">${body}</div>

  <div class="note">
    <strong>Done fixing?</strong> Turn sentinode off without removing it: set
    <code>SENTINODE_ENABLED=false</code> in the environment (the middleware becomes a no-op),
    or pass <code>{ enabled: false }</code>. This page is marked <code>noindex</code>
    and, in production, is protected by a token and limited to local requests by default.
  </div>
</main>
<script>
  const base = ${JSON.stringify(options.path)};
  const q = ${JSON.stringify(tokenQuery)};
  document.getElementById("rerun").addEventListener("click", async () => {
    const s = document.getElementById("status");
    s.textContent = "running…";
    try {
      await fetch(base + "/api/run" + q, { method: "POST" });
      location.reload();
    } catch (e) { s.textContent = "failed: " + e; }
  });
</script>
</body>
</html>`;
}
