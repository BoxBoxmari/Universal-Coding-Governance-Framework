import fs from "node:fs";
import path from "node:path";
import { withGovernanceFloor } from "./governance-floor.js";

export class ScopeViolationError extends Error {
  constructor(message: string, public readonly code: string) {
    super(message);
    this.name = "ScopeViolationError";
  }
}

function normalizePosix(p: string): string {
  return p.replace(/\\/g, "/");
}

export interface MatchGlobOptions {
  /** Defaults to filesystem case semantics: insensitive on Windows and macOS. */
  caseInsensitive?: boolean;
}

const CASE_INSENSITIVE_PLATFORM = process.platform === "win32" || process.platform === "darwin";

export function matchGlob(
  relPath: string,
  pattern: string,
  options: MatchGlobOptions = {},
): boolean {
  const target = normalizePosix(relPath).replace(/^\.\//, "");
  const pat = normalizePosix(pattern).replace(/^\.\//, "");
  const escaped = pat
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*\//g, "\u0000")
    .replace(/\*\*/g, "\u0001")
    .replace(/\*/g, "[^/]*")
    .replace(/\?/g, "[^/]")
    .replace(/\u0000/g, "(?:.*/)?")
    .replace(/\u0001/g, ".*");
  const caseInsensitive = options.caseInsensitive ?? CASE_INSENSITIVE_PLATFORM;
  // Risk rules follow filesystem semantics, while sensitive-path checks must not
  // be bypassable via `.ENV` on a case-sensitive Linux filesystem.
  const regex = new RegExp(`^${escaped}$`, caseInsensitive ? "i" : "");
  return regex.test(target);
}

export function matchGlobCaseInsensitive(relPath: string, pattern: string): boolean {
  return matchGlob(relPath, pattern, { caseInsensitive: true });
}

export class ScopeGuard {
  private readonly rootReal: string;
  private readonly sensitivePatterns: string[];

  constructor(workspaceRoot: string, sensitivePatterns: string[]) {
    this.rootReal = fs.realpathSync(path.resolve(workspaceRoot));
    // Gap 1 (post-#17): a policy written before the governance paths were added
    // must not leave task approvals, hook configs or audit state writable. The
    // floor is enforced in code; policy.json can only extend it.
    this.sensitivePatterns = withGovernanceFloor(sensitivePatterns);
  }

  public assertSafePath(inputPath: string): { absPath: string; relPath: string } {
    if (!inputPath || inputPath.includes("\0")) {
      throw new ScopeViolationError("Invalid path input", "INVALID_PATH");
    }

    const candidate = path.resolve(this.rootReal, inputPath);

    // Resolve closest existing ancestor to catch symlink escapes even for new files
    let checkTarget = candidate;
    const missingParts: string[] = [];
    while (!fs.existsSync(checkTarget)) {
      const parent = path.dirname(checkTarget);
      if (parent === checkTarget) break;
      missingParts.unshift(path.basename(checkTarget));
      checkTarget = parent;
    }

    const ancestorReal = fs.existsSync(checkTarget)
      ? fs.realpathSync(checkTarget)
      : checkTarget;
    const resolvedFinal = path.join(ancestorReal, ...missingParts);

    const rel = path.relative(this.rootReal, resolvedFinal);
    const isOutside =
      rel === ""
        ? false
        : rel.startsWith("..") || path.isAbsolute(rel);

    if (isOutside) {
      throw new ScopeViolationError(
        `Path escapes workspace root: ${inputPath}`,
        "PATH_TRAVERSAL_BLOCKED",
      );
    }

    const relPosix = normalizePosix(rel);
    for (const pattern of this.sensitivePatterns) {
      if (
        matchGlobCaseInsensitive(relPosix, pattern) ||
        matchGlobCaseInsensitive(path.basename(relPosix), pattern)
      ) {
        throw new ScopeViolationError(
          `Access to sensitive path blocked: ${relPosix}`,
          "SENSITIVE_PATH_BLOCKED",
        );
      }
    }

    return { absPath: resolvedFinal, relPath: relPosix };
  }

  public getRoot(): string {
    return this.rootReal;
  }
}
