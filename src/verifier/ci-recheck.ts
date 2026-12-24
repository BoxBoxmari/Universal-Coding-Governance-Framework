import { createHash } from "node:crypto";
import type { PolicyConfig, RiskProfile, Verdict } from "../contracts/types.js";
import { getChangedFilesResult, isUcgfRuntimeArtifact, runGit } from "../adapters/git-utils.js";
import { defaultPolicy } from "../kernel/default-policy.js";
import { withGovernanceFloor } from "../kernel/governance-floor.js";
import { parsePolicy } from "../kernel/policy-loader.js";
import { classifyFiles, isRiskProfile, resolveRiskProfile } from "../kernel/risk-classifier.js";
import { matchGlobCaseInsensitive } from "../kernel/scope-guard.js";
import { runPolicyChecks, type CheckExecutionResult } from "./verify-gate.js";

const POLICY_PATH = ".ucgf/policy.json";

/**
 * Result of re-checking a pull request outside the agent's workspace
 * (roadmap #16, Phase 1). Unlike a local verdict, nothing here is read from the
 * PR's own policy, task approvals or evidence: the policy comes from the merge
 * base, the changed set from `git diff merge-base..HEAD`, and the checks run are
 * the base policy's commands.
 */
export interface CiRecheckResult {
  verdict: Verdict;
  enforcement: "server-recheck";
  base_ref: string;
  merge_base: string | null;
  head_sha: string | null;
  policy_source: "base" | "default" | "unavailable";
  policy_sha256: string | null;
  risk_profile: RiskProfile;
  changed_files: string[];
  /** Changed files under the governance floor or the base policy's sensitive paths. */
  governance_paths_changed: string[];
  results: CheckExecutionResult[];
  missing_requirements: string[];
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

function loadBasePolicy(
  root: string,
  mergeBase: string,
): { policy: PolicyConfig; source: "base" | "default"; sha: string } | { error: string } {
  const listing = runGit(root, ["ls-tree", "--name-only", mergeBase, "--", POLICY_PATH]);
  if (listing === null) return { error: "base_policy_unreadable" };
  if (listing.trim() === "") {
    const policy = defaultPolicy();
    return { policy, source: "default", sha: sha256(JSON.stringify(policy)) };
  }
  const raw = runGit(root, ["show", `${mergeBase}:${POLICY_PATH}`]);
  if (raw === null) return { error: "base_policy_unreadable" };
  try {
    return { policy: parsePolicy(JSON.parse(raw)), source: "base", sha: sha256(raw) };
  } catch {
    return { error: "base_policy_invalid" };
  }
}

export function runCiRecheck(params: {
  workspaceRoot: string;
  baseRef: string;
  requestedProfile?: RiskProfile;
  timeoutMs?: number;
}): CiRecheckResult {
  const root = params.workspaceRoot;
  const missing: string[] = [];
  const result: CiRecheckResult = {
    verdict: "INCOMPLETE",
    enforcement: "server-recheck",
    base_ref: params.baseRef,
    merge_base: null,
    head_sha: runGit(root, ["rev-parse", "HEAD"])?.trim() || null,
    policy_source: "unavailable",
    policy_sha256: null,
    risk_profile: "CRITICAL",
    changed_files: [],
    governance_paths_changed: [],
    results: [],
    missing_requirements: missing,
  };

  const invalidRequested =
    params.requestedProfile !== undefined && !isRiskProfile(params.requestedProfile);
  if (invalidRequested) missing.push(`invalid_risk_profile:${String(params.requestedProfile)}`);

  const mergeBase = runGit(root, ["merge-base", params.baseRef, "HEAD"])?.trim() || null;
  if (!mergeBase) {
    missing.push("base_unresolved");
    return result;
  }
  result.merge_base = mergeBase;

  // The re-check judges committed content only. Uncommitted changes would be
  // checked but never merged, so their presence makes the verdict meaningless.
  const status = getChangedFilesResult(root);
  if (!status.ok) {
    missing.push("changed_files_unknown_git_status_failed");
    return result;
  }
  if (status.files.length > 0) {
    missing.push("workspace_not_clean");
    return result;
  }

  const base = loadBasePolicy(root, mergeBase);
  if ("error" in base) {
    missing.push(base.error);
    return result;
  }
  result.policy_source = base.source;
  result.policy_sha256 = base.sha;

  const diff = runGit(root, ["diff", "--name-only", "-z", "--no-renames", mergeBase, "HEAD"]);
  if (diff === null) {
    missing.push("changed_files_unknown_git_diff_failed");
    return result;
  }
  const changed = [...new Set(diff.split("\0").filter((f) => f.length > 0 && !isUcgfRuntimeArtifact(f)))].sort();
  result.changed_files = changed;

  const computed = classifyFiles(changed, base.policy);
  const profile = invalidRequested ? computed : resolveRiskProfile(computed, params.requestedProfile);
  result.risk_profile = profile;

  const protectedPatterns = withGovernanceFloor(base.policy.sensitive_paths);
  result.governance_paths_changed = changed.filter((f) => protectedPatterns.some((p) => matchGlobCaseInsensitive(f, p)));

  const checks = invalidRequested ? [] : base.policy.required_checks_by_profile[profile] ?? [];
  const run = runPolicyChecks(checks, base.policy, root, params.timeoutMs ?? 600_000);
  result.results = run.results;
  missing.push(...run.missing);

  if (run.results.some((r) => r.status === "failed")) {
    result.verdict = "BLOCKED";
  } else if (run.inconclusive.length > 0 || missing.length > 0) {
    missing.push(...run.inconclusive);
    result.verdict = "INCOMPLETE";
  } else if (result.governance_paths_changed.length > 0) {
    // Policy, task approvals, hook configs and CI definitions are the inputs a
    // hijacked agent would forge. A PR that changes them needs the owner, not a
    // green check (CODEOWNERS review or the owner's ruleset bypass).
    missing.push("governance_paths_changed_requires_owner");
    result.verdict = "ESCALATE";
  } else if (profile === "CRITICAL") {
    result.verdict = "ESCALATE";
  } else {
    result.verdict = "READY";
  }
  return result;
}
