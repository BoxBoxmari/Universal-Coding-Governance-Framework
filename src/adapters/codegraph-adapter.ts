import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { parseTsWithAst, type AstDiagnostic } from "./ts-ast-engine.js";

const SOURCE_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".go",
  ".rs",
]);
const IGNORE_DIRS = new Set([
  "node_modules",
  "dist",
  ".git",
  ".ucgf",
  ".agent",
  ".agents",
  ".claude",
  ".codex",
  ".cursor",
  ".opencode",
  "__pycache__",
  "target",
  ".venv",
  "venv",
  "vendor",
  "build",
  "coverage",
  ".next",
]);

const TS_IMPORT_RE =
  /(?:import\s+(?:[^'"]*from\s+)?|export\s+(?:[^'"]*from\s+)?|require\()\s*['"]([^'"]+)['"]/g;
const PY_IMPORT_RE = /^\s*from\s+(\.[A-Za-z0-9_.]*)\s+import\s+/gm;

export interface CodeSymbol {
  name: string;
  kind: "function" | "class" | "interface" | "type" | "const" | "struct" | "trait" | "enum";
  line: number;
  exported: boolean;
}

function normalizePosix(p: string): string {
  return p.replace(/\\/g, "/");
}

function walkSourceFiles(
  root: string,
  dir: string,
  acc: string[],
  prefix = "",
): void {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (IGNORE_DIRS.has(entry.name)) continue;
      walkSourceFiles(root, path.join(dir, entry.name), acc, prefix);
    } else if (SOURCE_EXTENSIONS.has(path.extname(entry.name))) {
      acc.push(prefix + normalizePosix(path.relative(root, path.join(dir, entry.name))));
    }
  }
}

function isInsideGitWorkTree(root: string): boolean {
  // Walk ancestors for a `.git` entry (directory or worktree file). This mirrors
  // Git's repository discovery for workspace subdirectories without spawning a
  // process on every freshness scan, and it stays fresh after `git init`.
  let dir = path.resolve(root);
  for (;;) {
    if (fs.existsSync(path.join(dir, ".git"))) return true;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  // Git can also be pointed at a repository/worktree via environment variables
  // even when no ancestor `.git` exists; probe Git only in that uncommon setup.
  if (
    !process.env.GIT_DIR &&
    !process.env.GIT_WORK_TREE &&
    !process.env.GIT_COMMON_DIR
  ) {
    return false;
  }
  try {
    const out = execFileSync("git", ["rev-parse", "--is-inside-work-tree"], {
      cwd: root,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 30_000,
      maxBuffer: 1024 * 1024,
      windowsHide: true,
    });
    return out.trim() === "true";
  } catch {
    return false;
  }
}

/**
 * issue #14: honor `.gitignore` when the workspace is inside a git work tree
 * (including a nested package directory with no local `.git` entry) by asking
 * git for tracked + untracked non-ignored files. Gitlink submodules are
 * recursed into so their sources stay indexed. Falls back to the directory walk
 * outside git (or if git is unavailable).
 */
function listSourceFiles(root: string, prefix = ""): string[] {
  if (isInsideGitWorkTree(root)) {
    try {
      const out = execFileSync(
        "git",
        [
          "ls-files",
          "--cached",
          "--others",
          "--exclude-standard",
          "--stage",
          "-z",
        ],
        {
          cwd: root,
          encoding: "utf8",
          maxBuffer: 64 * 1024 * 1024,
          timeout: 30_000,
          windowsHide: true,
        },
      );
      const files = new Set<string>();
      for (const raw of out.split("\0")) {
        if (!raw) continue;
        // Cached entries include `<mode> <oid> <stage>\t<path>`; untracked
        // entries are emitted as plain paths. Mode 160000 is a gitlink entry.
        const staged = raw.match(/^(\d{6}) [0-9a-f]+ [0-3]\t([\s\S]*)$/);
        const rel = normalizePosix(staged ? staged[2]! : raw);
        const isGitlink = staged?.[1] === "160000";
        if (rel.split("/").some((seg) => IGNORE_DIRS.has(seg))) continue;
        const abs = path.join(root, rel);
        if (isGitlink) {
          // Gitlink submodule: git ls-files emits one entry; recurse if initialized.
          if (fs.existsSync(path.join(abs, ".git"))) {
            for (const subFile of listSourceFiles(abs, `${rel}/`)) {
              files.add(subFile);
            }
          }
          continue;
        }
        if (!SOURCE_EXTENSIONS.has(path.extname(rel))) continue;
        try {
          if (!fs.statSync(abs).isFile()) continue;
        } catch {
          // tracked but deleted on disk: not part of the current index
          continue;
        }
        files.add(rel);
      }
      return [...files].sort().map((f) => prefix + f);
    } catch {
      // fall back to filesystem walk
    }
  }
  const acc: string[] = [];
  walkSourceFiles(root, root, acc, prefix);
  return acc.sort();
}

function resolveRelativeImport(
  fromRel: string,
  specifier: string,
  fileSet: Set<string>,
): string | null {
  if (!specifier.startsWith(".")) return null;
  const fromDir = path.dirname(fromRel);
  const raw = normalizePosix(
    path.posix.normalize(path.posix.join(fromDir.replace(/\\/g, "/"), specifier)),
  );
  const candidates = [
    raw,
    raw.replace(/\.js$/, ".ts"),
    raw.replace(/\.mjs$/, ".ts"),
    `${raw}.ts`,
    `${raw}.tsx`,
    `${raw}.js`,
    `${raw}.py`,
    `${raw}/index.ts`,
    `${raw}/index.js`,
    `${raw}/__init__.py`,
  ];
  for (const c of candidates) {
    if (fileSet.has(c)) return c;
  }
  return null;
}

function extractSymbols(content: string, ext: string): CodeSymbol[] {
  const symbols: CodeSymbol[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const lineNum = i + 1;

    if (ext === ".py") {
      const fn = line.match(/^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
      if (fn?.[1]) symbols.push({ name: fn[1], kind: "function", line: lineNum, exported: !fn[1].startsWith("_") });
      const cls = line.match(/^class\s+([A-Za-z_][A-Za-z0-9_]*)\b/);
      if (cls?.[1]) symbols.push({ name: cls[1], kind: "class", line: lineNum, exported: !cls[1].startsWith("_") });
      continue;
    }

    if (ext === ".go") {
      const fn = line.match(/^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
      if (fn?.[1]) symbols.push({ name: fn[1], kind: "function", line: lineNum, exported: /^[A-Z]/.test(fn[1]) });
      const ty = line.match(/^type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(struct|interface)\b/);
      if (ty?.[1]) {
        symbols.push({
          name: ty[1],
          kind: ty[2] === "interface" ? "interface" : "struct",
          line: lineNum,
          exported: /^[A-Z]/.test(ty[1]),
        });
      }
      continue;
    }

    if (ext === ".rs") {
      const fn = line.match(/^(pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b/);
      if (fn?.[2]) symbols.push({ name: fn[2], kind: "function", line: lineNum, exported: Boolean(fn[1]) });
      const ty = line.match(/^(pub\s+)?(struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b/);
      if (ty?.[2] && ty[3]) {
        symbols.push({
          name: ty[3],
          kind: ty[2] as "struct" | "enum" | "trait",
          line: lineNum,
          exported: Boolean(ty[1]),
        });
      }
      continue;
    }

    // TS / JS
    const tsMatch = line.match(
      /^(export\s+(?:default\s+)?)?(?:async\s+)?(function|class|interface|type|enum|const)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/,
    );
    if (tsMatch?.[2] && tsMatch[3]) {
      symbols.push({
        name: tsMatch[3],
        kind: tsMatch[2] as CodeSymbol["kind"],
        line: lineNum,
        exported: Boolean(tsMatch[1]),
      });
    }
  }
  return symbols;
}

/**
 * Deterministic multi-language local dependency & symbol graph analyzer.
 */
export class CodeGraphAdapter {
  private indexedSha: string | null = null;
  private indexedFingerprint: string | null = null;
  private reverseDeps = new Map<string, Set<string>>();
  private forwardDeps = new Map<string, Set<string>>();
  private symbolsByFile = new Map<string, CodeSymbol[]>();
  private diagnosticsByFile = new Map<string, AstDiagnostic[]>();
  private fileContents = new Map<string, string>();
  private astEngine: "typescript-compiler-api" | "regex-fallback" = "regex-fallback";
  private files: string[] = [];
  private batchDepth = 0;

  /**
   * issue #14: evaluate the freshness fingerprint ONCE per top-level request
   * instead of once per getter call (context_brief with N targets used to hash
   * the whole tree N+ times). Full-content hashing is kept deliberately: P1-A
   * requires a same-size, same-mtime edit to invalidate the index, which an
   * mtime/size stat cache would miss.
   */
  public batch<T>(currentGitSha: string | null, fn: () => T): T {
    if (this.batchDepth === 0) this.ensureFreshIndex(currentGitSha);
    this.batchDepth += 1;
    try {
      return fn();
    } finally {
      this.batchDepth -= 1;
    }
  }

  constructor(private readonly workspaceRoot: string) {}

  private computeWorkingTreeFingerprint(files: string[]): string {
    const h = createHash("sha256");
    for (const rel of [...files].sort()) {
      const abs = path.join(this.workspaceRoot, rel);
      try {
        const contentHash = createHash("sha256").update(fs.readFileSync(abs)).digest("hex");
        h.update(`${rel}:${contentHash}\n`);
      } catch {
        h.update(`${rel}:MISSING\n`);
      }
    }
    return h.digest("hex");
  }

  private ensureFreshIndex(currentGitSha: string | null): void {
    // Inside batch() the fingerprint was already evaluated for this request.
    if (this.batchDepth > 0) return;
    const currentFiles = listSourceFiles(this.workspaceRoot);
    const currentFp = this.computeWorkingTreeFingerprint(currentFiles);
    if (
      this.files.length === 0 ||
      this.indexedSha !== currentGitSha ||
      this.indexedFingerprint !== currentFp
    ) {
      this.buildIndex(currentGitSha);
    }
  }

  public buildIndex(currentGitSha: string | null): void {
    this.files = [];
    this.reverseDeps = new Map();
    this.forwardDeps = new Map();
    this.symbolsByFile = new Map();
    this.diagnosticsByFile = new Map();
    this.fileContents = new Map();
    this.astEngine = "regex-fallback";

    this.files = listSourceFiles(this.workspaceRoot);
    const fileSet = new Set(this.files);

    for (const rel of this.files) {
      const abs = path.join(this.workspaceRoot, rel);
      let content = "";
      try {
        content = fs.readFileSync(abs, "utf8");
      } catch {
        continue;
      }
      const ext = path.extname(rel);
      this.fileContents.set(rel, content);

      const imports: string[] = [];
      if (ext === ".py") {
        this.symbolsByFile.set(rel, extractSymbols(content, ext));
        PY_IMPORT_RE.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = PY_IMPORT_RE.exec(content)) !== null) {
          if (m[1]) {
            const dots = m[1].match(/^\.+/)?.[0] ?? ".";
            const rest = m[1].slice(dots.length).replace(/\./g, "/");
            const prefix = dots.length === 1 ? "./" : "../".repeat(dots.length - 1);
            imports.push(`${prefix}${rest}`);
          }
        }
      } else if (ext === ".go" || ext === ".rs") {
        this.symbolsByFile.set(rel, extractSymbols(content, ext));
      } else {
        const parsed = parseTsWithAst(rel, content);
        if (parsed) {
          this.astEngine = parsed.engine;
          this.symbolsByFile.set(rel, parsed.symbols);
          this.diagnosticsByFile.set(rel, parsed.diagnostics);
          imports.push(...parsed.imports);
        } else {
          this.symbolsByFile.set(rel, extractSymbols(content, ext));
          TS_IMPORT_RE.lastIndex = 0;
          let match: RegExpExecArray | null;
          while ((match = TS_IMPORT_RE.exec(content)) !== null) {
            if (match[1]) imports.push(match[1]);
          }
        }
      }

      for (const spec of imports) {
        const resolved = resolveRelativeImport(rel, spec, fileSet);
        if (!resolved) continue;

        let rev = this.reverseDeps.get(resolved);
        if (!rev) {
          rev = new Set();
          this.reverseDeps.set(resolved, rev);
        }
        rev.add(rel);

        let fwd = this.forwardDeps.get(rel);
        if (!fwd) {
          fwd = new Set();
          this.forwardDeps.set(rel, fwd);
        }
        fwd.add(resolved);
      }
    }
    this.indexedSha = currentGitSha;
    this.indexedFingerprint = this.computeWorkingTreeFingerprint(this.files);
  }

  public getAstEngine(): "typescript-compiler-api" | "regex-fallback" {
    return this.astEngine;
  }

  public getDiagnostics(relPath: string, currentGitSha: string | null): AstDiagnostic[] {
    this.ensureFreshIndex(currentGitSha);
    return this.diagnosticsByFile.get(normalizePosix(relPath).replace(/^\.\//, "")) ?? [];
  }

  public getSymbols(relPath: string, currentGitSha: string | null): CodeSymbol[] {
    this.ensureFreshIndex(currentGitSha);
    return this.symbolsByFile.get(normalizePosix(relPath).replace(/^\.\//, "")) ?? [];
  }

  public findSymbolReferences(
    symbolName: string,
    currentGitSha: string | null,
  ): Array<{ file: string; line: number }> {
    this.ensureFreshIndex(currentGitSha);
    const escaped = symbolName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(`\\b${escaped}\\b`);
    const hits: Array<{ file: string; line: number }> = [];
    for (const [file, content] of this.fileContents.entries()) {
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        if (re.test(lines[i] ?? "")) {
          hits.push({ file, line: i + 1 });
          if (hits.length >= 100) return hits;
        }
      }
    }
    return hits;
  }

  /**
   * Returns neighboring files (both forward & reverse deps) for graph-hop RRF ranking.
   */
  public getGraphNeighbors(
    targets: string[],
    depth: number = 1,
    currentGitSha: string | null = null,
  ): string[] {
    this.ensureFreshIndex(currentGitSha);
    const visited = new Set<string>(targets.map((t) => normalizePosix(t).replace(/^\.\//, "")));
    let frontier = [...visited];
    for (let d = 0; d < depth; d++) {
      const next: string[] = [];
      for (const node of frontier) {
        for (const n of this.reverseDeps.get(node) ?? []) {
          if (!visited.has(n)) {
            visited.add(n);
            next.push(n);
          }
        }
        for (const n of this.forwardDeps.get(node) ?? []) {
          if (!visited.has(n)) {
            visited.add(n);
            next.push(n);
          }
        }
      }
      frontier = next;
    }
    return [...visited].sort();
  }

  public analyzeImpact(params: {
    targets: string[];
    depth?: number;
    currentGitSha: string | null;
  }): {
    direct_dependents: string[];
    transitive_dependents: string[];
    affected_tests: string[];
    symbols: Record<string, CodeSymbol[]>;
    stale: boolean;
    index_sha: string | null;
  } {
    this.ensureFreshIndex(params.currentGitSha);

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
      /(\.test\.(ts|js|tsx|jsx)|_test\.(py|go)|test_.*\.py)$/.test(f),
    );

    const symbols: Record<string, CodeSymbol[]> = {};
    for (const t of normalizedTargets) {
      symbols[t] = this.symbolsByFile.get(t) ?? [];
    }

    return {
      direct_dependents: [...direct].sort(),
      transitive_dependents: [...transitive].sort(),
      affected_tests: [...new Set(affectedTests)].sort(),
      symbols,
      stale: this.indexedSha !== params.currentGitSha,
      index_sha: this.indexedSha,
    };
  }
}
