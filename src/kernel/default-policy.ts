import type { PolicyConfig } from "../contracts/types.js";
import { GOVERNANCE_FLOOR_PATHS } from "./governance-floor.js";

/**
 * The policy `ucgf init` writes, and the policy the CI re-check falls back to
 * when the base branch carries no `.ucgf/policy.json` (roadmap #16, Phase 1).
 * Returned fresh on every call so callers can never mutate a shared default.
 */
export function defaultPolicy(): PolicyConfig {
  return {
    version: "1.0",
    workspace_root: ".",
    offline_only: true,
    token_budget_default: 2000,
    sensitive_paths: [
      ".env",
      ".env.*",
      "*.pem",
      "*.key",
      "*.p12",
      "**/.ssh/**",
      // Listed for readability; ScopeGuard enforces these even if removed.
      ...GOVERNANCE_FLOOR_PATHS,
    ],
    risk_rules: [
      { profile: "CRITICAL", patterns: ["infra/**", "deploy/**", "security/**", "**/*.sql"] },
      { profile: "HIGH_RISK", patterns: ["**/auth/**", "**/payment/**", "**/crypto/**", "package.json", "tsconfig.json", ".ucgf/**"] },
      { profile: "LOW_RISK", patterns: ["**/*.md", "docs/**"] },
      { profile: "STANDARD", patterns: ["**/*"] },
    ],
    allowed_verify_commands: {
      typecheck: "npm run typecheck",
      build: "npm run build",
      unit_test: "npm test",
      offline_test: "npm run test:offline",
    },
    required_checks_by_profile: {
      READ_ONLY: [],
      LOW_RISK: [],
      STANDARD: ["typecheck", "unit_test"],
      HIGH_RISK: ["typecheck", "build", "unit_test"],
      CRITICAL: ["typecheck", "build", "unit_test", "offline_test"],
    },
  };
}
