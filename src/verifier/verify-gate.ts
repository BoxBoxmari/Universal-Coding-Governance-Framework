import { execSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { PolicyConfig, RiskProfile, Verdict } from "../contracts/types.js";
import { getChangedFiles, getDiffSha256, getGitSha, getPolicySha256 } from "../adapters/git-utils.js";
import { classifyFiles, resolveRiskProfile } from "../kernel/risk-classifier.js";

export interface CheckExecutionResult {
  name: string;
  command: string;
  exit_code: number;
  duration_ms: number;
  output_tail: string;
}

export interface VerifyGateResult {
  evidence_id: string;
  verdict: Verdict;
  risk_profile: RiskProfile;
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

  const changed = getChangedFiles(params.workspaceRoot);
  const computedProfile = classifyFiles(changed, params.policy);
  const effectiveProfile = resolveRiskProfile(computedProfile, params.requestedProfile);

  const requiredChecks = params.policy.required_checks_by_profile[effectiveProfile] ?? [];
  const requestedChecks =
    params.requestedChecks && params.requestedChecks.length > 0
      ? [...new Set([...requiredChecks, ...params.requestedChecks])]
      : requiredChecks;

  // If the policy drifted before the gate ran, do not execute any checks under a
  // stale rule set (commands are trusted policy content); emit INCOMPLETE instead.
  const driftAtStart = policyDrifted();
  const checksToRun = driftAtStart ? [] : requestedChecks;

  const diffBefore = getDiffSha256(params.workspaceRoot);
  const results: CheckExecutionResult[] = [];
  const missing: string[] = [];

  for (const checkName of checksToRun) {
    const cmd = params.policy.allowed_verify_commands[checkName];
    if (!cmd) {
      missing.push(`unknown_or_disallowed_check:${checkName}`);
      continue;
    }

    const start = Date.now();
    try {
      const out = execSync(cmd, {
        cwd: params.workspaceRoot,
        encoding: "utf8",
        timeout: params.timeoutMs ?? 120_000,
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      });
      results.push({
        name: checkName,
        command: cmd,
        exit_code: 0,
        duration_ms: Date.now() - start,
        output_tail: out.slice(-500),
      });
    } catch (err: unknown) {
      const e = err as { status?: number; stdout?: string; stderr?: string; message?: string };
      results.push({
        name: checkName,
        command: cmd,
        exit_code: typeof e.status === "number" ? e.status : 1,
        duration_ms: Date.now() - start,
        output_tail: `${e.stdout ?? ""}\n${e.stderr ?? ""}\n${e.message ?? ""}`.slice(-500),
      });
    }
  }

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
  } else if (results.some((r) => r.exit_code !== 0)) {
    verdict = "BLOCKED";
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
