import fs from "node:fs";
import path from "node:path";

const GUARD_SCRIPT_SOURCE = `#!/usr/bin/env node
// UCGF Native Pre-Execution Host Guard (zero external deps, zero network egress)
// Reads hook payload JSON from stdin; exits 2 to block sensitive/traversal writes.
import fs from "node:fs";
import path from "node:path";

const SENSITIVE_RE = [
  /(^|[\\\\/\\s"'=])\\.env(\\.|\\s|"|'|$)/i,
  /\\.pem(\\s|"|'|$)/i,
  /\\.key(\\s|"|'|$)/i,
  /\\.p12(\\s|"|'|$)/i,
  /(^|[\\\\/\\s"'=])\\.ssh([\\\\/\\s"']|$)/i,
  /(^|[\\\\/\\s"'=])\\.git[\\\\/](config|hooks|HEAD)(\\s|"|'|$)/i,
];

function collectPaths(obj, acc = []) {
  if (!obj || typeof obj !== "object") return acc;
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === "string" && /(path|file|target)/i.test(k)) {
      acc.push(v);
    } else if (typeof v === "object") {
      collectPaths(v, acc);
    }
  }
  return acc;
}

const raw = fs.readFileSync(0, "utf8").trim();
if (!raw) process.exit(0);

let payload;
try {
  payload = JSON.parse(raw);
} catch {
  console.error("[ucgf-guard] BLOCKED malformed hook payload (fail-closed)");
  process.exit(2);
}

const root = fs.realpathSync(path.resolve(process.env.UCGF_WORKSPACE || process.cwd()));
const toolInput = payload.tool_input ?? payload.input ?? payload;
const candidates = collectPaths(toolInput);

// POST-004: Also inspect shell command strings (Bash / PowerShell / shell tools)
const commandStr =
  typeof toolInput?.command === "string"
    ? toolInput.command
    : typeof payload?.command === "string"
      ? payload.command
      : null;

if (commandStr) {
  if (/--no-verify\\b/i.test(commandStr)) {
    console.error("[ucgf-guard] BLOCKED --no-verify bypass attempt in shell command");
    process.exit(2);
  }
  for (const re of SENSITIVE_RE) {
    if (re.test(commandStr)) {
      console.error(\`[ucgf-guard] BLOCKED sensitive path reference in shell command: \${commandStr.slice(0, 120)}\`);
      process.exit(2);
    }
  }
}

for (const candidate of candidates) {
  const normalized = String(candidate);
  if (normalized.includes("\\0")) {
    console.error("[ucgf-guard] BLOCKED null-byte path");
    process.exit(2);
  }
  for (const re of SENSITIVE_RE) {
    if (re.test(normalized)) {
      console.error(\`[ucgf-guard] BLOCKED sensitive path: \${normalized}\`);
      process.exit(2);
    }
  }
  let checkTarget = path.resolve(root, normalized);
  const missing = [];
  while (!fs.existsSync(checkTarget)) {
    const parent = path.dirname(checkTarget);
    if (parent === checkTarget) break;
    missing.unshift(path.basename(checkTarget));
    checkTarget = parent;
  }
  const realBase = fs.existsSync(checkTarget) ? fs.realpathSync(checkTarget) : checkTarget;
  const resolved = path.join(realBase, ...missing);
  const rel = path.relative(root, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    console.error(\`[ucgf-guard] BLOCKED path outside workspace: \${normalized}\`);
    process.exit(2);
  }
}

process.exit(0);
`;

export function installHostHooks(
  workspaceRoot: string,
  host: "all" | "claude" | "codex" = "all",
): { script_path: string; configs_written: string[] } {
  const hookDir = path.join(workspaceRoot, ".ucgf", "hooks");
  fs.mkdirSync(hookDir, { recursive: true });
  const scriptPath = path.join(hookDir, "pre-tool-guard.mjs");
  fs.writeFileSync(scriptPath, GUARD_SCRIPT_SOURCE, { encoding: "utf8", mode: 0o755 });

  const command = `node "${scriptPath}"`;
  const configsWritten: string[] = [];

  if (host === "all" || host === "claude") {
    const claudeSettingsPath = path.join(workspaceRoot, ".claude", "settings.json");
    fs.mkdirSync(path.dirname(claudeSettingsPath), { recursive: true });
    let existing: Record<string, unknown> = {};
    if (fs.existsSync(claudeSettingsPath)) {
      try {
        existing = JSON.parse(fs.readFileSync(claudeSettingsPath, "utf8")) as Record<string, unknown>;
      } catch {
        existing = {};
      }
    }
    const hooks = (existing.hooks as Record<string, unknown> | undefined) ?? {};
    hooks["PreToolUse"] = [
      {
        matcher: "Write|Edit|MultiEdit|Bash|PowerShell",
        hooks: [{ type: "command", command }],
      },
    ];
    existing.hooks = hooks;
    fs.writeFileSync(claudeSettingsPath, JSON.stringify(existing, null, 2) + "\n", "utf8");
    configsWritten.push(".claude/settings.json");
  }

  if (host === "all" || host === "codex") {
    const codexHooksPath = path.join(workspaceRoot, ".codex", "hooks.json");
    fs.mkdirSync(path.dirname(codexHooksPath), { recursive: true });
    let existing: Record<string, unknown> = {};
    if (fs.existsSync(codexHooksPath)) {
      try {
        existing = JSON.parse(fs.readFileSync(codexHooksPath, "utf8")) as Record<string, unknown>;
      } catch {
        existing = {};
      }
    }
    const hooks = (existing.hooks as Record<string, unknown> | undefined) ?? {};
    hooks["PreToolUse"] = [
      {
        matcher: "Write|Edit|MultiEdit|apply_patch|write_file|edit_file|Bash|PowerShell|shell",
        hooks: [{ type: "command", command }],
      },
    ];
    existing.hooks = hooks;
    fs.writeFileSync(codexHooksPath, JSON.stringify(existing, null, 2) + "\n", "utf8");
    configsWritten.push(".codex/hooks.json");
  }

  return {
    script_path: path.relative(workspaceRoot, scriptPath).replace(/\\/g, "/"),
    configs_written: configsWritten,
  };
}

export function detectHostHooks(workspaceRoot: string): {
  guard_script: boolean;
  claude_hook: boolean;
  codex_hook: boolean;
} {
  const guardScript = fs.existsSync(path.join(workspaceRoot, ".ucgf", "hooks", "pre-tool-guard.mjs"));
  const claudePath = path.join(workspaceRoot, ".claude", "settings.json");
  const claudeHook =
    fs.existsSync(claudePath) &&
    fs.readFileSync(claudePath, "utf8").includes("pre-tool-guard.mjs");
  const codexPath = path.join(workspaceRoot, ".codex", "hooks.json");
  const codexHook =
    fs.existsSync(codexPath) &&
    fs.readFileSync(codexPath, "utf8").includes("pre-tool-guard.mjs");
  return { guard_script: guardScript, claude_hook: claudeHook, codex_hook: codexHook };
}
