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

export function getUntrackedFiles(workspaceRoot: string): string[] {
  const out = runGit(workspaceRoot, ["ls-files", "--others", "--exclude-standard"]);
  if (!out) return [];
  return out
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((f) => f && !f.startsWith(".ucgf/evidence/") && !f.startsWith(".ucgf/audit/"))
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
 * HEAD SHA, .ucgf/policy.json content hash, git status, unstaged diff, staged diff,
 * and the content hash of every untracked file (excluding evidence/audit logs).
 */
export function getDiffSha256(workspaceRoot: string): string {
  const head = getGitSha(workspaceRoot) ?? "NO_HEAD";
  const policySha = getPolicySha256(workspaceRoot);
  const status = runGit(workspaceRoot, ["status", "--porcelain"]) ?? "NO_GIT";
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

export function getChangedFiles(workspaceRoot: string): string[] {
  const status = runGit(workspaceRoot, ["status", "--porcelain"]);
  if (!status) return [];
  return status
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => line.slice(2).trim().replace(/^"(.*)"$/, "$1"));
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
