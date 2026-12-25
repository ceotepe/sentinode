import type { Rule } from "../types.js";
import { sqlInjection, commandInjection, dangerousEval } from "./injection.js";
import { hardcodedSecret } from "./secrets.js";
import { openCors, insecureCookie, tlsVerificationDisabled } from "./configuration.js";

/** Every per-file static rule, in a stable order. */
export const allRules: Rule[] = [
  sqlInjection,
  commandInjection,
  dangerousEval,
  hardcodedSecret,
  openCors,
  insecureCookie,
  tlsVerificationDisabled,
];

export {
  sqlInjection,
  commandInjection,
  dangerousEval,
  hardcodedSecret,
  openCors,
  insecureCookie,
  tlsVerificationDisabled,
};
