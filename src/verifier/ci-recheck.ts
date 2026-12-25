import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import path from "node:path";
import type { PolicyConfig, RiskProfile, Verdict } from "../contracts/types.js";
import { getChangedFilesResult, runGit } from "../adapters/git-utils.js";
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
  /**
   * Changed files under the governance floor, the base policy's sensitive paths,
   * or the files that define what the base policy's commands execute.
   */
  governance_paths_changed: string[];
  prepare?: { command: string; exit_code: number; output_tail: string };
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


/**
 * Files that decide what the base policy's check commands actually execute.
 * `npm test` runs whatever the PR's package.json says, so a PR that edits it can
 * turn a required check into a no-op without touching the policy.
 */
export function commandDefinitionPaths(policy: PolicyConfig): string[] {
  const commands = Object.values(policy.allowed_verify_commands);
  const paths = new Set<string>();
  if (commands.some((c) => /(^|[\s;&|(])(npm|npx|pnpm|yarn|node --run)\b/.test(c))) {
    for (const p of ["package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", ".npmrc"]) {
      paths.add(p);
    }
  }
  if (commands.some((c) => /(^|[\s;&|(])make\b/.test(c))) {
    for (const p of ["Makefile", "makefile", "GNUmakefile"]) paths.add(p);
  }
  return [...paths];
}

function isGovernancePath(file: string, patterns: readonly string[]): boolean {
  // Same rule as ScopeGuard: a pattern matches the full path or the basename.
  const base = path.posix.basename(file);
  return patterns.some((p) => matchGlobCaseInsensitive(file, p) || matchGlobCaseInsensitive(base, p));
}

export function runCiRecheck(params: {
  workspaceRoot: string;
  baseRef: string;
  requestedProfile?: RiskProfile;
  timeoutMs?: number;
  /**
   * Command that prepares the checkout (for example `npm ci && npm run build`).
   * It comes from the caller (the protected workflow file), never from the PR,
   * and runs only after this trusted code is loaded.
   */
  prepareCommand?: string;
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
  // Every committed path counts, including ones UCGF ignores in a local
  // snapshot (.ucgf/hooks, .ucgf/evidence, ...): a PR can force-add them.
  const changed = [...new Set(diff.split("\0").filter((f) => f.length > 0))].sort();
  result.changed_files = changed;

  const computed = classifyFiles(changed, base.policy);
  const profile = invalidRequested ? computed : resolveRiskProfile(computed, params.requestedProfile);
  result.risk_profile = profile;

  const protectedPatterns = [
    ...withGovernanceFloor(base.policy.sensitive_paths),
    ...commandDefinitionPaths(base.policy),
  ];
  result.governance_paths_changed = changed.filter((f) => isGovernancePath(f, protectedPatterns));
  // Policy, task approvals, hook configs, CI definitions and the files behind
  // the check commands are the inputs a hijacked agent would forge. Changing
  // them needs the owner (CODEOWNERS review or the owner's bypass), whatever
  // the checks say; recorded even when a failing check decides the verdict.
  const governanceChanged = result.governance_paths_changed.length > 0;
  if (governanceChanged) missing.push("governance_paths_changed_requires_owner");

  const timeoutMs = params.timeoutMs ?? 600_000;
  if (params.prepareCommand) {
    const prep = spawnSync(params.prepareCommand, {
      cwd: root,
      shell: true,
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 64 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    const exit = prep.error ? -1 : prep.signal ? -1 : prep.status ?? 1;
    result.prepare = {
      command: params.prepareCommand,
      exit_code: exit,
      output_tail: `${prep.stdout ?? ""}\n${prep.stderr ?? ""}\n${prep.error?.message ?? ""}`.slice(-500),
    };
    if (exit !== 0) {
      missing.push("prepare_failed");
      result.verdict = "BLOCKED";
      return result;
    }
  }

  const checks = invalidRequested ? [] : base.policy.required_checks_by_profile[profile] ?? [];
  const run = runPolicyChecks(checks, base.policy, root, timeoutMs);
  result.results = run.results;
  missing.push(...run.missing);

  // A command that edits committed files would be judging a tree that is not
  // the one being merged.
  const after = getChangedFilesResult(root);
  const modified = !after.ok || after.files.length > 0;
  if (modified) missing.push("workspace_modified_during_verification");

  const otherMissing = missing.filter((m) => m !== "governance_paths_changed_requires_owner");
  if (run.results.some((r) => r.status === "failed")) {
    result.verdict = "BLOCKED";
  } else if (run.inconclusive.length > 0 || otherMissing.length > 0) {
    missing.push(...run.inconclusive);
    result.verdict = "INCOMPLETE";
  } else if (governanceChanged) {
    result.verdict = "ESCALATE";
  } else if (profile === "CRITICAL") {
    result.verdict = "ESCALATE";
  } else {
    result.verdict = "READY";
  }
  return result;
}
