import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export function getProjectId(workspaceRoot: string): string {
  const normalized = path.resolve(workspaceRoot).toLowerCase();
  return `proj_${createHash("sha256").update(normalized).digest("hex").slice(0, 12)}`;
}

function runGit(workspaceRoot: string, args: string[]): string | null {
  try {
    return execFileSync("git", args, {
      cwd: workspaceRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      windowsHide: true,
    });
  } catch {
    return null;
  }
}

export function getGitSha(workspaceRoot: string): string | null {
  const out = runGit(workspaceRoot, ["rev-parse", "--short=12", "HEAD"]);
  return out ? out.trim() || null : null;
}

/**
 * Runtime artifacts UCGF writes under `.ucgf/`. They must never count as user
 * changes: otherwise any memory write/audit/evidence invalidates the workspace
 * snapshot, and an un-ignored `.ucgf/` turns every verify into HIGH_RISK.
 */
const UCGF_RUNTIME_EXCLUDE_PREFIXES = [
  ".ucgf/ucgf.db",
  ".ucgf/evidence/",
  ".ucgf/audit/",
  ".ucgf/backups/",
  ".ucgf/release/",
  ".ucgf/hooks/",
];

export function isUcgfRuntimeArtifact(relPath: string): boolean {
  const p = relPath.replace(/\\/g, "/").replace(/^\.\//, "");
  return UCGF_RUNTIME_EXCLUDE_PREFIXES.some((prefix) => p === prefix || p.startsWith(prefix));
}

export function getUntrackedFiles(workspaceRoot: string): string[] {
  const out = runGit(workspaceRoot, ["ls-files", "--others", "--exclude-standard"]);
  if (!out) return [];
  return out
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((f) => f && !isUcgfRuntimeArtifact(f))
    .sort();
}

export function getPolicySha256(workspaceRoot: string): string {
  const policyPath = path.join(workspaceRoot, ".ucgf", "policy.json");
  if (!fs.existsSync(policyPath)) return "MISSING";
  try {
    return createHash("sha256").update(fs.readFileSync(policyPath)).digest("hex");
  } catch {
    return "UNREADABLE";
  }
}

/**
 * Computes a complete workspace snapshot SHA-256 covering:
 * HEAD SHA, .ucgf/policy.json content hash, changed-file list (renames and
 * untracked files expanded, UCGF runtime artifacts excluded), unstaged diff,
 * staged diff, and the content hash of every untracked file.
 */
export function getDiffSha256(workspaceRoot: string): string {
  const head = getGitSha(workspaceRoot) ?? "NO_HEAD";
  const policySha = getPolicySha256(workspaceRoot);
  const status = getChangedFiles(workspaceRoot).join("\n");
  const unstaged = runGit(workspaceRoot, ["diff"]) ?? "";
  const staged = runGit(workspaceRoot, ["diff", "--cached"]) ?? "";
  const untracked = getUntrackedFiles(workspaceRoot);

  const h = createHash("sha256");
  h.update(`HEAD:${head}\n---\n`);
  h.update(`POLICY:${policySha}\n---\n`);
  h.update(`STATUS:\n${status}\n---\n`);
  h.update(`UNSTAGED:\n${unstaged}\n---\n`);
  h.update(`STAGED:\n${staged}\n---\n`);
  h.update("UNTRACKED:\n");
  for (const rel of untracked) {
    const abs = path.join(workspaceRoot, rel);
    try {
      const stat = fs.statSync(abs);
      if (!stat.isFile()) continue;
      const contentHash = createHash("sha256").update(fs.readFileSync(abs)).digest("hex");
      h.update(`${rel}:${contentHash}\n`);
    } catch {
      h.update(`${rel}:UNREADABLE\n`);
    }
  }
  return h.digest("hex");
}

/**
 * Returns every changed path (tracked modifications, renames/copies with BOTH
 * source and destination, and untracked files expanded from directories).
 * Uses `git status --porcelain=v1 -z --untracked-files=all` so paths are never
 * quoted/escaped and renames cannot hide the destination behind `old -> new`.
 */
export function getChangedFiles(workspaceRoot: string): string[] {
  const status = runGit(workspaceRoot, ["status", "--porcelain=v1", "-z", "--untracked-files=all"]);
  if (!status) return [];
  const parts = status.split("\0");
  const files = new Set<string>();
  for (let i = 0; i < parts.length; i++) {
    const entry = parts[i];
    if (!entry || entry.length < 4) continue;
    const code = entry.slice(0, 2);
    const filePath = entry.slice(3);
    if (filePath && !isUcgfRuntimeArtifact(filePath)) files.add(filePath);
    // In -z format a rename/copy entry (R/C) is followed by the original path.
    if (code.includes("R") || code.includes("C")) {
      i += 1;
      const original = parts[i];
      if (original && !isUcgfRuntimeArtifact(original)) files.add(original);
    }
  }
  return [...files].sort();
}

const SECRET_PATTERNS: RegExp[] = [
  /(api[_-]?key|secret|token|password)\s*[:=]\s*["']?[A-Za-z0-9_\-./+=]{12,}["']?/gi,
  /sk-[A-Za-z0-9]{20,}/g,
  /ghp_[A-Za-z0-9]{20,}/g,
  /AKIA[0-9A-Z]{16}/g,
];

export function redactSecrets(text: string): string {
  let out = text;
  for (const re of SECRET_PATTERNS) {
    out = out.replace(re, "[REDACTED_SECRET]");
  }
  return out;
}
