import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const GIT_MAX_BUFFER = 64 * 1024 * 1024;

export function getProjectId(workspaceRoot: string): string {
  const normalized = path.resolve(workspaceRoot).toLowerCase();
  return `proj_${createHash("sha256").update(normalized).digest("hex").slice(0, 12)}`;
}

export function runGit(workspaceRoot: string, args: string[]): string | null {
  try {
    return execFileSync("git", args, {
      cwd: workspaceRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      windowsHide: true,
      maxBuffer: GIT_MAX_BUFFER,
    });
  } catch {
    return null;
  }
}

function isInsideGitWorkTree(workspaceRoot: string): boolean {
  return runGit(workspaceRoot, ["rev-parse", "--is-inside-work-tree"])?.trim() === "true";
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
const UCGF_RUNTIME_EXACT = new Set([
  ".ucgf/ucgf.db",
  ".ucgf/ucgf.db-wal",
  ".ucgf/ucgf.db-shm",
  ".ucgf/ucgf.db-journal",
]);
const UCGF_RUNTIME_DIR_PREFIXES = [
  ".ucgf/evidence/",
  ".ucgf/audit/",
  ".ucgf/backups/",
  ".ucgf/release/",
  ".ucgf/hooks/",
];
const UCGF_RUNTIME_DIFF_EXCLUDES = [
  ":(exclude,glob).ucgf/ucgf.db",
  ":(exclude,glob).ucgf/ucgf.db-wal",
  ":(exclude,glob).ucgf/ucgf.db-shm",
  ":(exclude,glob).ucgf/ucgf.db-journal",
  ":(exclude,glob).ucgf/evidence/**",
  ":(exclude,glob).ucgf/audit/**",
  ":(exclude,glob).ucgf/backups/**",
  ":(exclude,glob).ucgf/release/**",
  ":(exclude,glob).ucgf/hooks/**",
];

export function isUcgfRuntimeArtifact(relPath: string): boolean {
  // git always emits POSIX separators; do not rewrite backslashes, which are
  // legal filename characters on POSIX and could hide a real file.
  const p = relPath.replace(/^\.\//, "");
  return (
    UCGF_RUNTIME_EXACT.has(p) ||
    UCGF_RUNTIME_DIR_PREFIXES.some((prefix) => p.startsWith(prefix))
  );
}

function diffExcludingRuntime(workspaceRoot: string, args: string[]): string {
  return (
    runGit(workspaceRoot, [
      "diff",
      ...args,
      "--",
      ".",
      ...UCGF_RUNTIME_DIFF_EXCLUDES,
    ]) ?? ""
  );
}

export function getUntrackedFiles(workspaceRoot: string): string[] {
  const out = runGit(workspaceRoot, ["ls-files", "-z", "--others", "--exclude-standard"]);
  if (!out) return [];
  return out
    .split("\0")
    .filter((f) => f.length > 0 && !isUcgfRuntimeArtifact(f))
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
  const changedResult = getChangedFilesResult(workspaceRoot);
  const status = changedResult.ok ? changedResult.files.join("\n") : "STATUS_UNKNOWN";
  const unstaged = diffExcludingRuntime(workspaceRoot, []);
  const staged = diffExcludingRuntime(workspaceRoot, ["--cached"]);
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

export interface ChangedFilesResult {
  ok: boolean;
  files: string[];
}

/**
 * Returns every changed path (tracked modifications, renames/copies with BOTH
 * source and destination, and untracked files expanded from directories), or
 * `ok: false` when git status itself failed inside a repository. A null git
 * status result is unknown changes, never "no changes".
 * Uses `git status --porcelain=v1 -z --untracked-files=all` so paths are never
 * quoted/escaped and renames cannot hide the destination behind `old -> new`.
 */
export function getChangedFilesResult(workspaceRoot: string): ChangedFilesResult {
  const status = runGit(workspaceRoot, ["status", "--porcelain=v1", "-z", "--untracked-files=all"]);
  if (status === null) {
    // Outside a git work tree there are no tracked changes by definition.
    if (isInsideGitWorkTree(workspaceRoot)) return { ok: false, files: [] };
    return { ok: true, files: [] };
  }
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
  return { ok: true, files: [...files].sort() };
}

/**
 * Convenience accessor for callers that treat an unknown change set as an
 * error. `getDiffSha256` and the verify gate use `getChangedFilesResult`
 * directly so they can fail closed with an explicit INCOMPLETE verdict.
 */
export function getChangedFiles(workspaceRoot: string): string[] {
  const res = getChangedFilesResult(workspaceRoot);
  if (!res.ok) {
    throw new Error(`git status failed in ${workspaceRoot}: changed files are unknown`);
  }
  return res.files;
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
