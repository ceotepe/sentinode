import type { Probe, Finding, ProbeContext } from "../types.js";
import { get } from "./helpers.js";

/**
 * Resilience / rate-limit check. This is deliberately NOT a stress test or a
 * flood: it sends a small, hard-capped burst (never more than
 * `ctx.maxRequests`, default 30) to one endpoint and checks whether the server
 * ever responds with 429 (Too Many Requests). The point is to confirm that a
 * rate limiter exists and engages — a safe signal that the app can shed load —
 * not to overwhelm anything. Run it only against your own app.
 */
export const rateLimitPresence: Probe = {
  id: "rate-limit",
  category: "resilience",
  title: "Rate limiting engages under a small burst",
  async run(ctx: ProbeContext): Promise<Finding[]> {
    const path = ctx.paths[0] ?? "/";
    const burst = Math.min(ctx.maxRequests, 30);
    if (burst < 5) return []; // too small to conclude anything

    let saw429 = false;
    let completed = 0;

    // Sequential with a tiny gap so we never behave like a flood.
    for (let i = 0; i < burst; i++) {
      const res = await get(ctx, path);
      if (res.errored) continue;
      completed++;
      if (res.status === 429) {
        saw429 = true;
        break; // as soon as the limiter speaks, we have our answer
      }
    }

    if (completed === 0) return [];

    if (!saw429) {
      return [
        {
          ruleId: this.id,
          severity: "medium",
          confidence: "low",
          category: "resilience",
          title: "No rate limiting observed under a small burst",
          description:
            `Sent ${completed} quick requests to \`${path}\` and never received a 429. The endpoint may have no rate limit, leaving it open to brute-force and resource exhaustion. (A small burst cannot prove the limiter is absent — only that it did not engage this quickly.)`,
          remediation:
            "Add `express-rate-limit` to this route and to auth endpoints, and enforce limits at your reverse proxy / CDN as well.",
          target: ctx.baseUrl + path,
          references: ["https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html"],
        },
      ];
    }

    return [];
  },
};
