/**
 * Governance floor: paths that UCGF itself protects regardless of what
 * `.ucgf/policy.json` says. A policy file is workspace data (it may predate a
 * release, or be edited by anyone with write access), so it can only ADD
 * protected paths, never remove these. Every one of them can grant or forge
 * authority: policy and audit state, task approvals, host hook configs, the
 * Git hooks directory, and CI definitions.
 */
export const GOVERNANCE_FLOOR_PATHS: readonly string[] = Object.freeze([
  ".git/**",
  ".ucgf/**",
  ".knowns/tasks/**",
  ".claude/**",
  ".codex/**",
  ".cursor/**",
  ".github/**",
  ".mcp.json",
  "opencode.json",
  "opencode.jsonc",
  "AGENTS.md",
  "CLAUDE.md",
]);

/** Floor entries the given policy does not list verbatim (informational only). */
export function missingFloorPaths(sensitivePaths: readonly string[]): string[] {
  const present = new Set(sensitivePaths.map((p) => p.replace(/\\/g, "/").replace(/^\.\//, "")));
  return GOVERNANCE_FLOOR_PATHS.filter((p) => !present.has(p));
}

/** Effective sensitive patterns: the floor first, then the policy's own entries. */
export function withGovernanceFloor(sensitivePaths: readonly string[]): string[] {
  return [...new Set([...GOVERNANCE_FLOOR_PATHS, ...sensitivePaths])];
}
