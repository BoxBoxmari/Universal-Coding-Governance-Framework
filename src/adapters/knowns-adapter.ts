import fs from "node:fs";
import path from "node:path";

export interface KnownsItem {
  id: string;
  kind: "task" | "spec" | "decision";
  title: string;
  entity_key?: string;
  status?: string;
  valid_at?: string;
  path: string;
}

function parseSimpleFrontmatter(content: string): Record<string, string> {
  const match = content.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!match || !match[1]) return {};
  const result: Record<string, string> = {};
  for (const line of match[1].split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim().replace(/^["']|["']$/g, "");
    if (key) result[key] = val;
  }
  return result;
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
      const fm = parseSimpleFrontmatter(content);
      items.push({
        id: fm.id ?? path.basename(file, ".md"),
        kind,
        title: fm.title ?? path.basename(file, ".md"),
        entity_key: fm.entity_key,
        status: fm.status ?? "active",
        valid_at: fm.valid_at,
        path: path.relative(this.workspaceRoot, abs).replace(/\\/g, "/"),
      });
    }
    return items;
  }

  /**
   * Generates standard stdio MCP config files for supported hosts.
   */
  public writeHostConfigs(host: "all" | "claude" | "cursor" | "codex" | "opencode"): string[] {
    const serverEntry = {
      command: "node",
      args: [path.resolve(this.workspaceRoot, "dist/mcp/server.js")],
      env: { UCGF_WORKSPACE: path.resolve(this.workspaceRoot) },
    };

    const written: string[] = [];
    const writeJson = (relPath: string, key: string) => {
      const target = path.join(this.workspaceRoot, relPath);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      let existing: Record<string, unknown> = {};
      if (fs.existsSync(target)) {
        try {
          existing = JSON.parse(fs.readFileSync(target, "utf8")) as Record<string, unknown>;
        } catch {
          existing = {};
        }
      }
      const servers = (existing[key] as Record<string, unknown> | undefined) ?? {};
      servers["ucgf"] = serverEntry;
      existing[key] = servers;
      fs.writeFileSync(target, JSON.stringify(existing, null, 2) + "\n", "utf8");
      written.push(relPath);
    };

    if (host === "all" || host === "claude") {
      writeJson(".mcp.json", "mcpServers");
    }
    if (host === "all" || host === "cursor") {
      writeJson(".cursor/mcp.json", "mcpServers");
    }
    if (host === "all" || host === "opencode") {
      writeJson("opencode.json", "mcp");
    }
    if (host === "all" || host === "codex") {
      const target = path.join(this.workspaceRoot, ".codex", "config.toml");
      fs.mkdirSync(path.dirname(target), { recursive: true });
      const block = `\n[mcp_servers.ucgf]\ncommand = "node"\nargs = [${JSON.stringify(serverEntry.args[0])}]\n`;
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
