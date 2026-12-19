import type { PolicyConfig, RiskProfile } from "../contracts/types.js";
import { matchGlob } from "./scope-guard.js";

const RISK_ORDER: Record<RiskProfile, number> = {
  READ_ONLY: 0,
  LOW_RISK: 1,
  STANDARD: 2,
  HIGH_RISK: 3,
  CRITICAL: 4,
};

export function isRiskProfile(value: unknown): value is RiskProfile {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(RISK_ORDER, value);
}

export function maxRisk(a: RiskProfile, b: RiskProfile): RiskProfile {
  if (!isRiskProfile(a) || !isRiskProfile(b)) {
    // Fail closed: an unknown profile must never silently win the comparison.
    throw new Error(`Unknown risk profile: ${String(!isRiskProfile(a) ? a : b)}`);
  }
  return RISK_ORDER[a] >= RISK_ORDER[b] ? a : b;
}

export function classifyFiles(relPaths: string[], policy: PolicyConfig): RiskProfile {
  if (relPaths.length === 0) return "READ_ONLY";
  let highest: RiskProfile = "LOW_RISK";

  for (const relPath of relPaths) {
    let fileProfile: RiskProfile = "STANDARD";
    for (const rule of policy.risk_rules) {
      if (rule.patterns.some((p) => matchGlob(relPath, p))) {
        fileProfile = rule.profile;
        break;
      }
    }
    highest = maxRisk(highest, fileProfile);
  }
  return highest;
}

/**
 * Prevents an agent/caller from downgrading risk below the policy-computed baseline.
 */
export function resolveRiskProfile(
  computed: RiskProfile,
  requested?: RiskProfile,
): RiskProfile {
  if (!requested) return computed;
  return maxRisk(computed, requested);
}
