import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { AuditLogger } from "../kernel/audit-logger.js";
import { classifyFiles, resolveRiskProfile } from "../kernel/risk-classifier.js";
import { ScopeGuard, ScopeViolationError } from "../kernel/scope-guard.js";
import type { PolicyConfig } from "../contracts/types.js";

const mockPolicy: PolicyConfig = {
  version: "1.0",
  workspace_root: ".",
  offline_only: true,
  token_budget_default: 2000,
  sensitive_paths: [".env", ".env.*", "*.key", ".git/**"],
  risk_rules: [
    { profile: "CRITICAL", patterns: ["**/*.sql", "infra/**"] },
    { profile: "HIGH_RISK", patterns: ["**/auth/**", "package.json"] },
    { profile: "LOW_RISK", patterns: ["**/*.md"] },
    { profile: "STANDARD", patterns: ["**/*"] },
  ],
  allowed_verify_commands: {},
  required_checks_by_profile: {
    READ_ONLY: [],
    LOW_RISK: [],
    STANDARD: [],
    HIGH_RISK: [],
    CRITICAL: [],
  },
};

test("ScopeGuard blocks path traversal and sensitive paths", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-scope-"));
  try {
    const guard = new ScopeGuard(tmp, mockPolicy.sensitive_paths);
    assert.throws(
      () => guard.assertSafePath("../outside.txt"),
      (err: unknown) => err instanceof ScopeViolationError && err.code === "PATH_TRAVERSAL_BLOCKED",
    );
    assert.throws(
      () => guard.assertSafePath(".env"),
      (err: unknown) => err instanceof ScopeViolationError && err.code === "SENSITIVE_PATH_BLOCKED",
    );
    assert.throws(
      () => guard.assertSafePath("config/private.key"),
      (err: unknown) => err instanceof ScopeViolationError && err.code === "SENSITIVE_PATH_BLOCKED",
    );
    const ok = guard.assertSafePath("src/index.ts");
    assert.equal(ok.relPath, "src/index.ts");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("RiskClassifier prevents downgrading risk profile", () => {
  const computed = classifyFiles(["src/auth/login.ts", "README.md"], mockPolicy);
  assert.equal(computed, "HIGH_RISK");
  assert.equal(resolveRiskProfile(computed, "LOW_RISK"), "HIGH_RISK");
  assert.equal(resolveRiskProfile(computed, "CRITICAL"), "CRITICAL");
});

test("AuditLogger maintains verifiable hash chain and detects tampering", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-audit-"));
  try {
    const logger = new AuditLogger(tmp);
    logger.log({
      action: "write",
      project_id: "p1",
      git_sha: "abc",
      status: "ok",
      summary: "first",
    });
    logger.log({
      action: "verify",
      project_id: "p1",
      git_sha: "abc",
      status: "READY",
      summary: "second",
    });
    assert.deepEqual(logger.verifyChain(), {
      valid: true,
      count: 2,
      checkpoint_verified: true,
    });

    const logPath = path.join(tmp, ".ucgf", "audit", "audit.jsonl");
    const tampered = fs.readFileSync(logPath, "utf8").replace("first", "tampered");
    fs.writeFileSync(logPath, tampered, "utf8");
    assert.equal(logger.verifyChain().valid, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
