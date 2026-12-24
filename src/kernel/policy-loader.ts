import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import { RiskProfileSchema, type PolicyConfig } from "../contracts/types.js";

const PolicySchema = z.object({
  version: z.string().min(1),
  workspace_root: z.string().min(1),
  offline_only: z.boolean(),
  token_budget_default: z.number().int().min(100).max(16000),
  sensitive_paths: z.array(z.string()),
  risk_rules: z.array(
    z.object({
      profile: RiskProfileSchema,
      patterns: z.array(z.string()),
    }),
  ),
  allowed_verify_commands: z.record(z.string(), z.string()),
  required_checks_by_profile: z.object({
    READ_ONLY: z.array(z.string()),
    LOW_RISK: z.array(z.string()),
    STANDARD: z.array(z.string()),
    HIGH_RISK: z.array(z.string()),
    CRITICAL: z.array(z.string()),
  }),
});

export class PolicyError extends Error {
  constructor(message: string, public readonly code: string = "POLICY_LOAD_FAILED") {
    super(message);
    this.name = "PolicyError";
  }
}

/** Validate raw policy JSON (already parsed) against the policy schema. */
export function parsePolicy(raw: unknown): PolicyConfig {
  const parsed = PolicySchema.safeParse(raw);
  if (!parsed.success) {
    throw new PolicyError(
      `Policy schema validation failed: ${parsed.error.message}`,
      "POLICY_INVALID_SCHEMA",
    );
  }
  return parsed.data;
}

export function loadPolicy(projectRoot: string): PolicyConfig {
  const policyPath = path.join(projectRoot, ".ucgf", "policy.json");
  if (!fs.existsSync(policyPath)) {
    throw new PolicyError(`Missing policy file: ${policyPath}`, "POLICY_MISSING");
  }
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(policyPath, "utf8"));
  } catch (err) {
    throw new PolicyError(
      `Invalid JSON in policy file: ${err instanceof Error ? err.message : String(err)}`,
      "POLICY_INVALID_JSON",
    );
  }
  return parsePolicy(raw);
}
