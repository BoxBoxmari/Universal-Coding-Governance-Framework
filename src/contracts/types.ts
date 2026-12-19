import { z } from "zod";

export const RiskProfileSchema = z.enum([
  "READ_ONLY",
  "LOW_RISK",
  "STANDARD",
  "HIGH_RISK",
  "CRITICAL",
]);
export type RiskProfile = z.infer<typeof RiskProfileSchema>;

export const VerdictSchema = z.enum([
  "READY",
  "BLOCKED",
  "INCOMPLETE",
  "ESCALATE",
]);
export type Verdict = z.infer<typeof VerdictSchema>;

export const EnforcementLevelSchema = z.enum([
  "ADVISORY_ONLY",
  "ENFORCEMENT_PARTIAL",
  "HOST_ENFORCED",
]);
export type EnforcementLevel = z.infer<typeof EnforcementLevelSchema>;

export const ResponseStatusSchema = z.enum([
  "ok",
  "degraded",
  "blocked",
  "error",
]);
export type ResponseStatus = z.infer<typeof ResponseStatusSchema>;

export const MemoryScopeSchema = z.enum(["project", "task", "session"]);
export type MemoryScope = z.infer<typeof MemoryScopeSchema>;

export const MemoryKindSchema = z.enum([
  "decision",
  "failure_sig",
  "convention",
  "lesson",
]);
export type MemoryKind = z.infer<typeof MemoryKindSchema>;

export interface PolicyConfig {
  version: string;
  workspace_root: string;
  offline_only: boolean;
  token_budget_default: number;
  sensitive_paths: string[];
  risk_rules: Array<{ profile: RiskProfile; patterns: string[] }>;
  allowed_verify_commands: Record<string, string>;
  required_checks_by_profile: Record<RiskProfile, string[]>;
}
