import type { Probe } from "../types.js";
import { securityHeaders } from "./headers.js";
import { sqlInjectionReflection } from "./injection.js";
import { rateLimitPresence } from "./resilience.js";

export const allProbes: Probe[] = [
  securityHeaders,
  sqlInjectionReflection,
  rateLimitPresence,
];

export { securityHeaders, sqlInjectionReflection, rateLimitPresence };
