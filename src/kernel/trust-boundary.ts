import type { RiskProfile } from "../contracts/types.js";

/**
 * Trust boundary of a verdict produced on the agent's own machine (roadmap #16).
 *
 * Threat model: STANDARD and below guard against a careless agent, so a local
 * verdict is sufficient. HIGH_RISK and CRITICAL assume the agent may be
 * hijacked. An agent with shell access running as the same OS user can reach
 * every local artifact UCGF relies on (task approvals, policy, audit log,
 * hook configs), so no local verdict for those profiles is a security boundary.
 *
 * - `local`: the local verdict is sufficient for this profile.
 * - `advisory-local`: the local verdict is friction plus an audit trail only;
 *   it must be re-verified by a trust anchor outside the workspace (the
 *   Phase 1 GitHub Action, reading policy from the base branch) before it
 *   counts as approval.
 */
export type LocalEnforcement = "local" | "advisory-local";

export const ADVISORY_LOCAL_PROFILES: readonly RiskProfile[] = Object.freeze([
  "HIGH_RISK",
  "CRITICAL",
] as RiskProfile[]);

export function localEnforcementFor(profile: RiskProfile): LocalEnforcement {
  return ADVISORY_LOCAL_PROFILES.includes(profile) ? "advisory-local" : "local";
}

export const ADVISORY_LOCAL_NOTE =
  "HIGH_RISK/CRITICAL verdicts and writes are advisory-local: an agent with shell access as the same OS user can self-approve a task in .knowns/tasks. Treat them as approved only after re-verification outside the workspace (roadmap #16, Phase 1).";
