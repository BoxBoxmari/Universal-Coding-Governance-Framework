import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { MemoryStore } from "../memory/memory-store.js";

const INSTALLATION_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const MARKER_START = "<!-- UCGF:START -->";
const MARKER_END = "<!-- UCGF:END -->";

export interface KnownsItem {
  id: string;
  kind: "task" | "spec" | "decision";
  title: string;
  entity_key?: string;
  status?: string;
  valid_at?: string;
  body: string;
  path: string;
}

function parseFrontmatterAndBody(content: string): {
  frontmatter: Record<string, string>;
  body: string;
} {
  const match = content.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  if (!match || !match[1]) return { frontmatter: {}, body: content.trim() };
  const frontmatter: Record<string, string> = {};
  for (const line of match[1].split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim().replace(/^["']|["']$/g, "");
    if (key) frontmatter[key] = val;
  }
  return { frontmatter, body: (match[2] ?? "").trim() };
}

export class KnownsAdapter {
  private readonly knownsRoot: string;

  constructor(private readonly workspaceRoot: string) {
    this.knownsRoot = path.join(workspaceRoot, ".knowns");
  }

  public isAvailable(): boolean {
    return fs.existsSync(this.knownsRoot);
  }

  public listItems(kind: "task" | "spec" | "decision"): KnownsItem[] {
    const folderName = kind === "task" ? "tasks" : kind === "spec" ? "specs" : "decisions";
    const dir = path.join(this.knownsRoot, folderName);
    if (!fs.existsSync(dir)) return [];

    const items: KnownsItem[] = [];
    for (const file of fs.readdirSync(dir)) {
      if (!file.endsWith(".md")) continue;
      const abs = path.join(dir, file);
      const content = fs.readFileSync(abs, "utf8");
      const { frontmatter: fm, body } = parseFrontmatterAndBody(content);
      items.push({
        id: fm.id ?? path.basename(file, ".md"),
        kind,
        title: fm.title ?? path.basename(file, ".md"),
        entity_key: fm.entity_key,
        // A task without an explicit status must NOT look approved: default to `draft`.
        status: fm.status ?? "draft",
        valid_at: fm.valid_at,
        body,
        path: path.relative(this.workspaceRoot, abs).replace(/\\/g, "/"),
      });
    }
    return items;
  }

  /**
   * Idempotently syncs `.knowns/decisions/*.md` into the local SQLite memory store.
   */
  public syncDecisionsToMemory(
    store: MemoryStore,
    projectId: string,
    gitSha: string,
  ): { synced: number; deduplicated: number; superseded: number } {
    const decisions = this.listItems("decision").filter((d) => d.status !== "superseded");
    let synced = 0;
    let deduplicated = 0;
    let superseded = 0;

    for (const d of decisions) {
      const entityKey = d.entity_key ?? `decision.${d.id}`;
      const content = d.body ? `${d.title} — ${d.body}` : d.title;
      const res = store.addMemory({
        project_id: projectId,
        scope: "project",
        kind: "decision",
        entity_key: entityKey,
        content,
        source_ref: `knowns:${d.id}`,
        git_sha: gitSha,
        valid_at: d.valid_at,
      });
      if (res.deduplicated) deduplicated += 1;
      else synced += 1;
      superseded += res.superseded_ids.length;
    }
    return { synced, deduplicated, superseded };
  }

  /**
   * Writes a structured Markdown item (task, spec, or decision) with YAML frontmatter back to `.knowns/`.
   */
  public writeItem(params: {
    kind: "task" | "spec" | "decision";
    id: string;
    title: string;
    entity_key?: string;
    status?: string;
    valid_at?: string;
    body: string;
  }): { relPath: string; absPath: string } {
    const folderName =
      params.kind === "task" ? "tasks" : params.kind === "spec" ? "specs" : "decisions";
    const safeId = params.id.replace(/[^A-Za-z0-9_-]/g, "_");
    const dir = path.join(this.knownsRoot, folderName);
    fs.mkdirSync(dir, { recursive: true });
    const absPath = path.join(dir, `${safeId}.md`);
    // Frontmatter is line-oriented: collapse CR/LF so a value cannot inject extra keys.
    const fmValue = (v: string) => v.replace(/[\r\n]+/g, " ").trim();
    const lines = [
      "---",
      `id: ${safeId}`,
      `title: ${fmValue(params.title)}`,
      ...(params.entity_key ? [`entity_key: ${fmValue(params.entity_key)}`] : []),
      `status: ${fmValue(params.status ?? "draft")}`,
      `valid_at: ${fmValue(params.valid_at ?? new Date().toISOString())}`,
      "---",
      "",
      params.body.trim(),
      "",
    ];
    fs.writeFileSync(absPath, lines.join("\n"), "utf8");
    return {
      relPath: path.relative(this.workspaceRoot, absPath).replace(/\\/g, "/"),
      absPath,
    };
  }

  /**
   * Compiles active Knowns decisions and core UCGF governance workflow into synchronized host rule files.
   */
  public compileRules(): string[] {
    const decisions = this.listItems("decision").filter((d) => d.status !== "superseded");
    const decisionLines = decisions.map(
      (d) => `- **${d.entity_key ?? d.id}** (${d.id}): ${d.title}`,
    );
    const body = [
      "# UCGF Governance Rules (Auto-Compiled from `.knowns/`)",
      "",
      "Always follow this deterministic workflow using the `ucgf` MCP server:",
      "1. Start coding tasks with `ucgf_context_brief`.",
      "2. Before editing source files, run `ucgf_impact_check` on target files.",
      "3. Write files with `ucgf_safe_write` using `expected_sha256` preconditions.",
      "4. Before declaring completion, run `ucgf_verify_gate` and confirm verdict `READY`.",
      "5. Record confirmed decisions and failure signatures with `ucgf_memory_record`.",
      "",
      "## Active Architecture Decisions",
      ...(decisionLines.length > 0 ? decisionLines : ["- (none yet)"]),
      "",
    ].join("\n");

    const managedBlock = `${MARKER_START}\n${body}\n${MARKER_END}`;
    const targets = [
      "AGENTS.md",
      "CLAUDE.md",
      ".cursor/rules/ucgf.mdc",
      ".codex/ucgf.md",
    ];
    const written: string[] = [];
    for (const rel of targets) {
      const abs = path.join(this.workspaceRoot, rel);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      if (fs.existsSync(abs) && (rel === "AGENTS.md" || rel === "CLAUDE.md")) {
        const existing = fs.readFileSync(abs, "utf8");
        const startIdx = existing.indexOf(MARKER_START);
        const endIdx = existing.indexOf(MARKER_END);
        let nextContent: string;
        if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
          nextContent =
            existing.slice(0, startIdx) +
            managedBlock +
            existing.slice(endIdx + MARKER_END.length);
        } else {
          nextContent = `${existing.trimEnd()}\n\n${managedBlock}\n`;
        }
        fs.writeFileSync(abs, nextContent, "utf8");
      } else {
        const content = rel.endsWith(".mdc")
          ? `---\ndescription: UCGF Auto-Compiled Governance Rules\nalwaysApply: true\n---\n\n${managedBlock}\n`
          : `${managedBlock}\n`;
        fs.writeFileSync(abs, content, "utf8");
      }
      written.push(rel);
    }
    return written;
  }

  /**
   * Generates standard stdio MCP config files for supported hosts.
   * Resolves the MCP server executable from the UCGF installation root (not workspaceRoot).
   */
  public writeHostConfigs(host: "all" | "claude" | "cursor" | "codex" | "opencode"): string[] {
    const serverScript = path.resolve(INSTALLATION_ROOT, "dist/mcp/server.js");
    const serverArgs = [serverScript];
    const workspaceEnv = { UCGF_WORKSPACE: path.resolve(this.workspaceRoot) };

    const written: string[] = [];
    const readExistingConfig = (target: string): Record<string, unknown> => {
      if (!fs.existsSync(target)) return {};
      let parsed: unknown;
      try {
        parsed = JSON.parse(fs.readFileSync(target, "utf8"));
      } catch (err) {
        // issue #7: never replace an unparseable config with {}.
        throw new Error(
          `Refusing to overwrite unparseable config ${target}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error(`Refusing to overwrite non-object config ${target}`);
      }
      return parsed as Record<string, unknown>;
    };
    const writeJson = (relPath: string, key: string, makeEntry: () => unknown) => {
      const target = path.join(this.workspaceRoot, relPath);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      const existing = readExistingConfig(target);
      const servers = (existing[key] as Record<string, unknown> | undefined) ?? {};
      servers["ucgf"] = makeEntry();
      existing[key] = servers;
      fs.writeFileSync(target, JSON.stringify(existing, null, 2) + "\n", "utf8");
      written.push(relPath);
    };

    if (host === "all" || host === "claude") {
      writeJson(".mcp.json", "mcpServers", () => ({
        command: "node",
        args: serverArgs,
        env: workspaceEnv,
      }));
    }
    if (host === "all" || host === "cursor") {
      writeJson(".cursor/mcp.json", "mcpServers", () => ({
        command: "node",
        args: serverArgs,
        env: workspaceEnv,
      }));
    }
    if (host === "all" || host === "opencode") {
      // OpenCode local MCP servers use `command: string[]`, `type: "local"`,
      // `enabled` and `environment` (not `args`/`env`).
      writeJson("opencode.json", "mcp", () => ({
        type: "local",
        command: ["node", serverScript],
        enabled: true,
        environment: workspaceEnv,
      }));
    }
    if (host === "all" || host === "codex") {
      const target = path.join(this.workspaceRoot, ".codex", "config.toml");
      fs.mkdirSync(path.dirname(target), { recursive: true });
      const block = `\n[mcp_servers.ucgf]\ncommand = "node"\nargs = [${JSON.stringify(serverArgs[0])}]\n\n[mcp_servers.ucgf.env]\nUCGF_WORKSPACE = ${JSON.stringify(path.resolve(this.workspaceRoot))}\n`;
      if (!fs.existsSync(target)) {
        fs.writeFileSync(target, block.trimStart(), "utf8");
      } else {
        const current = fs.readFileSync(target, "utf8");
        if (!current.includes("[mcp_servers.ucgf]")) {
          fs.appendFileSync(target, block, "utf8");
        }
      }
      written.push(".codex/config.toml");
    }

    return written;
  }
}
