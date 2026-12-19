import fs from "node:fs";
import path from "node:path";

export class ScopeViolationError extends Error {
  constructor(message: string, public readonly code: string) {
    super(message);
    this.name = "ScopeViolationError";
  }
}

function normalizePosix(p: string): string {
  return p.replace(/\\/g, "/");
}

export function matchGlob(relPath: string, pattern: string): boolean {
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
  // Always case-insensitive: macOS (APFS) and Windows resolve `.ENV` to `.env`,
  // so a platform-dependent flag is a real bypass, not a cosmetic difference.
  const regex = new RegExp(`^${escaped}$`, "i");
  return regex.test(target);
}

export class ScopeGuard {
  private readonly rootReal: string;

  constructor(
    workspaceRoot: string,
    private readonly sensitivePatterns: string[],
  ) {
    this.rootReal = fs.realpathSync(path.resolve(workspaceRoot));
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
        matchGlob(relPosix, pattern) ||
        matchGlob(path.basename(relPosix), pattern)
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
