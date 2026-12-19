import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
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

export function getDiffSha256(workspaceRoot: string): string {
  const status = runGit(workspaceRoot, ["status", "--porcelain"]) ?? "NO_GIT";
  const unstaged = runGit(workspaceRoot, ["diff"]) ?? "";
  const staged = runGit(workspaceRoot, ["diff", "--cached"]) ?? "";
  return createHash("sha256")
    .update(status)
    .update("\n---\n")
    .update(unstaged)
    .update("\n---\n")
    .update(staged)
    .digest("hex");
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
