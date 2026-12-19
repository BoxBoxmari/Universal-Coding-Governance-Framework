import fs from "node:fs";
import path from "node:path";

const SOURCE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);
const IGNORE_DIRS = new Set(["node_modules", "dist", ".git", ".ucgf", ".agent", ".agents"]);

const IMPORT_RE =
  /(?:import\s+(?:[^'"]*from\s+)?|export\s+(?:[^'"]*from\s+)?|require\()\s*['"]([^'"]+)['"]/g;

function normalizePosix(p: string): string {
  return p.replace(/\\/g, "/");
}

function walkSourceFiles(root: string, dir: string, acc: string[]): void {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (IGNORE_DIRS.has(entry.name)) continue;
      walkSourceFiles(root, path.join(dir, entry.name), acc);
    } else if (SOURCE_EXTENSIONS.has(path.extname(entry.name))) {
      acc.push(normalizePosix(path.relative(root, path.join(dir, entry.name))));
    }
  }
}

function resolveRelativeImport(
  root: string,
  fromRel: string,
  specifier: string,
  fileSet: Set<string>,
): string | null {
  if (!specifier.startsWith(".")) return null;
  const fromDir = path.dirname(fromRel);
  const raw = normalizePosix(path.posix.normalize(path.posix.join(fromDir.replace(/\\/g, "/"), specifier)));
  const candidates = [
    raw,
    raw.replace(/\.js$/, ".ts"),
    raw.replace(/\.mjs$/, ".ts"),
    `${raw}.ts`,
    `${raw}.tsx`,
    `${raw}.js`,
    `${raw}/index.ts`,
    `${raw}/index.js`,
  ];
  for (const c of candidates) {
    if (fileSet.has(c)) return c;
  }
  return null;
}

/**
 * Deterministic local dependency graph analyzer (AST/import-level impact analysis).
 */
export class CodeGraphAdapter {
  private indexedSha: string | null = null;
  private reverseDeps = new Map<string, Set<string>>();
  private files: string[] = [];

  constructor(private readonly workspaceRoot: string) {}

  public buildIndex(currentGitSha: string | null): void {
    this.files = [];
    this.reverseDeps = new Map();
    walkSourceFiles(this.workspaceRoot, this.workspaceRoot, this.files);
    const fileSet = new Set(this.files);

    for (const rel of this.files) {
      const abs = path.join(this.workspaceRoot, rel);
      let content = "";
      try {
        content = fs.readFileSync(abs, "utf8");
      } catch {
        continue;
      }
      IMPORT_RE.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = IMPORT_RE.exec(content)) !== null) {
        const spec = match[1];
        if (!spec) continue;
        const resolved = resolveRelativeImport(this.workspaceRoot, rel, spec, fileSet);
        if (!resolved) continue;
        let deps = this.reverseDeps.get(resolved);
        if (!deps) {
          deps = new Set();
          this.reverseDeps.set(resolved, deps);
        }
        deps.add(rel);
      }
    }
    this.indexedSha = currentGitSha;
  }

  public analyzeImpact(params: {
    targets: string[];
    depth?: number;
    currentGitSha: string | null;
  }): {
    direct_dependents: string[];
    transitive_dependents: string[];
    affected_tests: string[];
    stale: boolean;
    index_sha: string | null;
  } {
    if (this.files.length === 0 || this.indexedSha !== params.currentGitSha) {
      this.buildIndex(params.currentGitSha);
    }

    const maxDepth = params.depth ?? 2;
    const normalizedTargets = params.targets.map((t) => normalizePosix(t).replace(/^\.\//, ""));
    const direct = new Set<string>();
    const transitive = new Set<string>();
    const visited = new Set<string>(normalizedTargets);

    let frontier = [...normalizedTargets];
    for (let d = 1; d <= maxDepth; d++) {
      const next: string[] = [];
      for (const node of frontier) {
        const callers = this.reverseDeps.get(node);
        if (!callers) continue;
        for (const caller of callers) {
          if (visited.has(caller)) continue;
          visited.add(caller);
          if (d === 1) direct.add(caller);
          else transitive.add(caller);
          next.push(caller);
        }
      }
      frontier = next;
    }

    const affectedTests = [...direct, ...transitive, ...normalizedTargets].filter((f) =>
      /\.test\.(ts|js|tsx|jsx)$/.test(f),
    );

    return {
      direct_dependents: [...direct].sort(),
      transitive_dependents: [...transitive].sort(),
      affected_tests: [...new Set(affectedTests)].sort(),
      stale: this.indexedSha !== params.currentGitSha,
      index_sha: this.indexedSha,
    };
  }
}
