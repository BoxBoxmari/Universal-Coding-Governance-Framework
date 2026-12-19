import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import type { CodeSymbol } from "./codegraph-adapter.js";

const require = createRequire(import.meta.url);

type TsModule = typeof import("typescript");

let cachedTs: TsModule | null | undefined;

export function loadTypeScriptApi(): TsModule | null {
  if (cachedTs !== undefined) return cachedTs;
  try {
    cachedTs = require("typescript") as TsModule;
  } catch {
    cachedTs = null;
  }
  return cachedTs;
}

export interface AstDiagnostic {
  file: string;
  line: number;
  column: number;
  code: number;
  message: string;
  category: "error" | "warning" | "suggestion" | "message";
}

export interface ParsedTsFile {
  engine: "typescript-compiler-api";
  imports: string[];
  symbols: CodeSymbol[];
  diagnostics: AstDiagnostic[];
}

function hasExportModifier(ts: TsModule, node: import("typescript").Node): boolean {
  if (!ts.canHaveModifiers(node)) return false;
  const mods = ts.getModifiers(node);
  return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
}

function getScriptKind(ts: TsModule, filePath: string): import("typescript").ScriptKind {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === ".tsx") return ts.ScriptKind.TSX;
  if (ext === ".jsx") return ts.ScriptKind.JSX;
  if (ext === ".js" || ext === ".mjs" || ext === ".cjs") return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

export function parseTsWithAst(relPath: string, content: string): ParsedTsFile | null {
  const ts = loadTypeScriptApi();
  if (!ts) return null;

  const sf = ts.createSourceFile(
    relPath,
    content,
    ts.ScriptTarget.Latest,
    true,
    getScriptKind(ts, relPath),
  );

  const imports: string[] = [];
  const symbols: CodeSymbol[] = [];

  const getLine = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1;

  const visit = (node: import("typescript").Node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      imports.push(node.moduleSpecifier.text);
    } else if (
      ts.isExportDeclaration(node) &&
      node.moduleSpecifier &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      imports.push(node.moduleSpecifier.text);
    } else if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "require" &&
      node.arguments.length === 1 &&
      node.arguments[0] &&
      ts.isStringLiteral(node.arguments[0])
    ) {
      imports.push(node.arguments[0].text);
    } else if (
      ts.isCallExpression(node) &&
      node.expression.kind === ts.SyntaxKind.ImportKeyword &&
      node.arguments.length === 1 &&
      node.arguments[0] &&
      ts.isStringLiteral(node.arguments[0])
    ) {
      imports.push(node.arguments[0].text);
    } else if (ts.isFunctionDeclaration(node) && node.name) {
      symbols.push({
        name: node.name.text,
        kind: "function",
        line: getLine(node.getStart(sf)),
        exported: hasExportModifier(ts, node),
      });
    } else if (ts.isClassDeclaration(node) && node.name) {
      symbols.push({
        name: node.name.text,
        kind: "class",
        line: getLine(node.getStart(sf)),
        exported: hasExportModifier(ts, node),
      });
    } else if (ts.isInterfaceDeclaration(node)) {
      symbols.push({
        name: node.name.text,
        kind: "interface",
        line: getLine(node.getStart(sf)),
        exported: hasExportModifier(ts, node),
      });
    } else if (ts.isTypeAliasDeclaration(node)) {
      symbols.push({
        name: node.name.text,
        kind: "type",
        line: getLine(node.getStart(sf)),
        exported: hasExportModifier(ts, node),
      });
    } else if (ts.isEnumDeclaration(node)) {
      symbols.push({
        name: node.name.text,
        kind: "enum",
        line: getLine(node.getStart(sf)),
        exported: hasExportModifier(ts, node),
      });
    } else if (ts.isVariableStatement(node) && node.parent === sf) {
      const exported = hasExportModifier(ts, node);
      for (const decl of node.declarationList.declarations) {
        if (ts.isIdentifier(decl.name)) {
          symbols.push({
            name: decl.name.text,
            kind: "const",
            line: getLine(decl.getStart(sf)),
            exported,
          });
        }
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sf);

  // Extract syntax diagnostics without spawning an external LSP daemon
  const syntactic = (sf as unknown as { parseDiagnostics?: import("typescript").DiagnosticWithLocation[] })
    .parseDiagnostics ?? [];
  const diagnostics: AstDiagnostic[] = syntactic.map((d) => {
    const lc = d.start !== undefined ? sf.getLineAndCharacterOfPosition(d.start) : { line: 0, character: 0 };
    return {
      file: relPath,
      line: lc.line + 1,
      column: lc.character + 1,
      code: d.code,
      message: ts.flattenDiagnosticMessageText(d.messageText, "\n"),
      category:
        d.category === ts.DiagnosticCategory.Error
          ? "error"
          : d.category === ts.DiagnosticCategory.Warning
            ? "warning"
            : d.category === ts.DiagnosticCategory.Suggestion
              ? "suggestion"
              : "message",
    };
  });

  return {
    engine: "typescript-compiler-api",
    imports,
    symbols,
    diagnostics,
  };
}

export interface ExternalEngineStatus {
  ast_engine: "typescript-compiler-api" | "regex-fallback";
  typescript_version: string | null;
  binaries: Record<string, { installed: boolean; path: string | null }>;
}

const PROBED_BINARIES = [
  "my-pi-mcp",
  "codegraph",
  "knowns",
  "tree-sitter",
  "typescript-language-server",
  "pyright-langserver",
  "gopls",
  "rust-analyzer",
];

function findBinary(name: string): string | null {
  try {
    const cmd = process.platform === "win32" ? "where.exe" : "which";
    const out = execFileSync(cmd, [name], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      windowsHide: true,
      timeout: 3000,
    }).trim();
    const first = out.split(/\r?\n/)[0]?.trim();
    return first && fs.existsSync(first) ? first : null;
  } catch {
    return null;
  }
}

export function probeExternalEngines(): ExternalEngineStatus {
  const ts = loadTypeScriptApi();
  const binaries: Record<string, { installed: boolean; path: string | null }> = {};
  for (const bin of PROBED_BINARIES) {
    const found = findBinary(bin);
    binaries[bin] = { installed: Boolean(found), path: found };
  }
  return {
    ast_engine: ts ? "typescript-compiler-api" : "regex-fallback",
    typescript_version: ts ? ts.version : null,
    binaries,
  };
}
