import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { PolicyConfig, RiskProfile, Verdict } from "../contracts/types.js";
import { getChangedFilesResult, getDiffSha256, getGitSha, getPolicySha256 } from "../adapters/git-utils.js";
import { classifyFiles, isRiskProfile, resolveRiskProfile } from "../kernel/risk-classifier.js";
import { localEnforcementFor, type LocalEnforcement } from "../kernel/trust-boundary.js";

export interface CheckExecutionResult {
  name: string;
  command: string;
  exit_code: number;
  duration_ms: number;
  output_tail: string;
  /** issue #13: distinguishes a real failure from an inconclusive run. */
  status?: "passed" | "failed" | "timeout" | "output_overflow" | "signaled";
}

export interface VerifyGateResult {
  evidence_id: string;
  verdict: Verdict;
  risk_profile: RiskProfile;
  /**
   * Roadmap #16: `advisory-local` for HIGH_RISK/CRITICAL. A local verdict for
   * those profiles is never sufficient on its own; it needs re-verification
   * by a trust anchor the agent cannot reach.
   */
  enforcement: LocalEnforcement;
  diff_sha256_before: string;
  diff_sha256_after: string;
  results: CheckExecutionResult[];
  missing_requirements: string[];
  evidence_path: string;
}

export function runVerifyGate(params: {
  workspaceRoot: string;
  policy: PolicyConfig;
  requestedProfile?: RiskProfile;
  requestedChecks?: string[];
  timeoutMs?: number;
  /**
   * POST-003-C: the policy content hash the in-memory `policy` object was loaded
   * from. When provided, the gate fails closed if the policy file on disk no
   * longer matches — both before running checks (checks are skipped entirely)
   * and after computing the evidence fingerprint — so a READY verdict can never
   * be produced under a stale rule set while binding evidence to a fresh hash.
   */
  expectedPolicySha?: string;
}): VerifyGateResult {
  const policyDrifted = (): boolean =>
    params.expectedPolicySha !== undefined &&
    getPolicySha256(params.workspaceRoot) !== params.expectedPolicySha;

  const changedResult = getChangedFilesResult(params.workspaceRoot);
  const statusKnown = changedResult.ok;
  const changed = changedResult.files;
  const computedProfile = classifyFiles(changed, params.policy);
  // issue #4: an unknown requested profile must never bypass checks.
  const invalidRequested =
    params.requestedProfile !== undefined && !isRiskProfile(params.requestedProfile);
  const effectiveProfile = invalidRequested
    ? computedProfile
    : resolveRiskProfile(computedProfile, params.requestedProfile);

  const requiredChecks = params.policy.required_checks_by_profile[effectiveProfile] ?? [];
  const requestedChecks =
    params.requestedChecks && params.requestedChecks.length > 0
      ? [...new Set([...requiredChecks, ...params.requestedChecks])]
      : requiredChecks;

  // If the policy drifted before the gate ran, do not execute any checks under a
  // stale rule set (commands are trusted policy content); emit INCOMPLETE instead.
  // Likewise if git status failed, the changed set is unknown: skip checks.
  const driftAtStart = policyDrifted();
  const checksToRun = driftAtStart || invalidRequested || !statusKnown ? [] : requestedChecks;

  const diffBefore = getDiffSha256(params.workspaceRoot);
  const results: CheckExecutionResult[] = [];
  const missing: string[] = [];
  const inconclusive: string[] = [];
  if (invalidRequested) missing.push(`invalid_risk_profile:${String(params.requestedProfile)}`);
  const timeoutMs = params.timeoutMs ?? 120_000;

  const run = runPolicyChecks(checksToRun, params.policy, params.workspaceRoot, timeoutMs);
  results.push(...run.results);
  missing.push(...run.missing);
  inconclusive.push(...run.inconclusive);

  const diffAfter = getDiffSha256(params.workspaceRoot);
  let verdict: Verdict = "READY";

  // Re-check after the run: drift can occur between the pre-check and the
  // fingerprints (both would then embed the new policy hash), or mid-run.
  if (policyDrifted()) {
    missing.push("policy_changed_requires_restart");
    verdict = "INCOMPLETE";
  } else if (diffBefore !== diffAfter) {
    missing.push("workspace_modified_during_verification");
    verdict = "INCOMPLETE";
  } else if (!statusKnown) {
    missing.push("changed_files_unknown_git_status_failed");
    verdict = "INCOMPLETE";
  } else if (
    results.some((r) => r.status === "failed" || (r.status === undefined && r.exit_code !== 0))
  ) {
    // A real check failure outranks inconclusive runs (timeouts/overflow).
    verdict = "BLOCKED";
  } else if (inconclusive.length > 0) {
    missing.push(...inconclusive);
    verdict = "INCOMPLETE";
  } else if (missing.length > 0) {
    verdict = "INCOMPLETE";
  } else if (effectiveProfile === "CRITICAL") {
    verdict = "ESCALATE";
  }

  const evidenceId = `ev_${new Date().toISOString().replace(/[:.]/g, "-")}_${randomUUID().slice(0, 8)}`;
  const evidenceDir = path.join(params.workspaceRoot, ".ucgf", "evidence");
  fs.mkdirSync(evidenceDir, { recursive: true });
  const evidencePath = path.join(evidenceDir, `${evidenceId}.json`);
  const payload: VerifyGateResult = {
    evidence_id: evidenceId,
    verdict,
    risk_profile: effectiveProfile,
    enforcement: localEnforcementFor(effectiveProfile),
    diff_sha256_before: diffBefore,
    diff_sha256_after: diffAfter,
    results,
    missing_requirements: missing,
    evidence_path: path.relative(params.workspaceRoot, evidencePath).replace(/\\/g, "/"),
  };

  fs.writeFileSync(
    evidencePath,
    JSON.stringify(
      {
        ...payload,
        git_sha: getGitSha(params.workspaceRoot),
        policy_version: params.policy.version,
        policy_sha256: getPolicySha256(params.workspaceRoot),
        checks_config: checksToRun.map((name) => ({
          name,
          command: params.policy.allowed_verify_commands[name] ?? null,
        })),
        created_at: new Date().toISOString(),
      },
      null,
      2,
    ) + "\n",
    "utf8",
  );

  return payload;
}

/**
 * Run the named checks with the commands the given policy allows. Shared by the
 * local verify gate and the CI re-check (roadmap #16, Phase 1), which passes
 * the base branch's policy so a PR can never choose which commands run.
 */
export function runPolicyChecks(
  checkNames: readonly string[],
  policy: PolicyConfig,
  cwd: string,
  timeoutMs: number,
): { results: CheckExecutionResult[]; missing: string[]; inconclusive: string[] } {
  const results: CheckExecutionResult[] = [];
  const missing: string[] = [];
  const inconclusive: string[] = [];
  for (const checkName of checkNames) {
    const cmd = policy.allowed_verify_commands[checkName];
    if (!cmd) {
      missing.push(`unknown_or_disallowed_check:${checkName}`);
      continue;
    }

    const start = Date.now();
    // issue #13: large check output must not be misreported as a failed check
    // (execSync's 1 MiB default throws ENOBUFS), and timeouts/signals are
    // inconclusive rather than failures.
    const res = spawnSync(cmd, {
      cwd: cwd,
      shell: true,
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 64 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    const tail = `${res.stdout ?? ""}\n${res.stderr ?? ""}\n${res.error?.message ?? ""}`.slice(-500);
    let status: CheckExecutionResult["status"];
    let exitCode: number;
    if (res.error) {
      const code = (res.error as NodeJS.ErrnoException).code;
      if (code === "ETIMEDOUT") {
        status = "timeout";
        exitCode = -1;
        inconclusive.push(`check_timeout:${checkName}`);
      } else if (code === "ENOBUFS") {
        status = "output_overflow";
        exitCode = -1;
        inconclusive.push(`check_output_overflow:${checkName}`);
      } else {
        status = "failed";
        exitCode = 1;
      }
    } else if (res.signal) {
      status = "signaled";
      exitCode = -1;
      inconclusive.push(`check_signaled:${checkName}:${res.signal}`);
    } else {
      exitCode = res.status ?? 1;
      status = exitCode === 0 ? "passed" : "failed";
    }
    results.push({
      name: checkName,
      command: cmd,
      exit_code: exitCode,
      duration_ms: Date.now() - start,
      output_tail: tail,
      status,
    });
  }

  return { results, missing, inconclusive };
}
