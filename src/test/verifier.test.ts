import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type { PolicyConfig } from "../contracts/types.js";
import { runVerifyGate } from "../verifier/verify-gate.js";

function makeTempPolicy(commands: Record<string, string>): PolicyConfig {
  return {
    version: "1.0",
    workspace_root: ".",
    offline_only: true,
    token_budget_default: 2000,
    sensitive_paths: [".env"],
    risk_rules: [{ profile: "STANDARD", patterns: ["**/*"] }],
    allowed_verify_commands: commands,
    required_checks_by_profile: {
      READ_ONLY: [],
      LOW_RISK: [],
      STANDARD: ["pass_check"],
      HIGH_RISK: ["pass_check"],
      CRITICAL: ["pass_check"],
    },
  };
}

test("runVerifyGate returns READY, BLOCKED, INCOMPLETE, and ESCALATE verdicts", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-verify-"));
  try {
    // READY
    const ready = runVerifyGate({
      workspaceRoot: tmp,
      policy: makeTempPolicy({ pass_check: `node -e "process.exit(0)"` }),
      requestedProfile: "STANDARD",
    });
    assert.equal(ready.verdict, "READY");
    assert.ok(fs.existsSync(path.join(tmp, ready.evidence_path)));

    // BLOCKED
    const blocked = runVerifyGate({
      workspaceRoot: tmp,
      policy: makeTempPolicy({ pass_check: `node -e "process.exit(2)"` }),
      requestedProfile: "STANDARD",
    });
    assert.equal(blocked.verdict, "BLOCKED");

    // INCOMPLETE (unknown/disallowed check)
    const incomplete = runVerifyGate({
      workspaceRoot: tmp,
      policy: makeTempPolicy({ pass_check: `node -e "process.exit(0)"` }),
      requestedProfile: "STANDARD",
      requestedChecks: ["evil_shell_cmd"],
    });
    assert.equal(incomplete.verdict, "INCOMPLETE");
    assert.ok(incomplete.missing_requirements.includes("unknown_or_disallowed_check:evil_shell_cmd"));

    // ESCALATE (CRITICAL profile with all checks passing)
    const escalate = runVerifyGate({
      workspaceRoot: tmp,
      policy: makeTempPolicy({ pass_check: `node -e "process.exit(0)"` }),
      requestedProfile: "CRITICAL",
    });
    assert.equal(escalate.verdict, "ESCALATE");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
