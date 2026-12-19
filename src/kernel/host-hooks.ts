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
  // Governance-protected paths: an agent must not disable or rewrite its own guard/policy.
  /(^|[\\\\/\\s"'=])\\.claude[\\\\/]settings(\\.local)?\\.json(\\s|"|'|$)/i,
  /(^|[\\\\/\\s"'=])\\.codex[\\\\/](hooks\\.json|config\\.toml)(\\s|"|'|$)/i,
  /(^|[\\\\/\\s"'=])\\.ucgf[\\\\/](policy\\.json|hooks|audit|backups)/i,
  /(^|[\\\\/\\s"'=])\\.knowns[\\\\/]tasks[\\\\/]/i,
  /(^|[\\\\/\\s"'=])\\.mcp\\.json(\\s|"|'|$)/i,
  /(^|[\\\\/\\s"'=])\\.cursor[\\\\/]mcp\\.json(\\s|"|'|$)/i,
  /(^|[\\\\/\\s"'=])opencode\\.jsonc?(\\s|"|'|$)/i,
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
  // issue #7: cover --no-verify, its short form 'git commit -n', and hooksPath overrides.
  if (
    /--no-verify\\b/i.test(commandStr) ||
    /\\bgit\\b[^\\n]*\\bcommit\\b[^\\n]*\\s-n\\b/i.test(commandStr) ||
    /\\bcore\\.hooksPath\\b/i.test(commandStr)
  ) {
    console.error("[ucgf-guard] BLOCKED hook bypass attempt in shell command");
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

function readJsonObjectConfig(filePath: string): Record<string, unknown> {
  if (!fs.existsSync(filePath)) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (err) {
    // issue #7: never reset an unparseable user config to {} (loses all settings).
    throw new Error(
      `Refusing to overwrite unparseable config ${filePath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Refusing to overwrite non-object config ${filePath}`);
  }
  return parsed as Record<string, unknown>;
}

/**
 * issue #7: merge the UCGF PreToolUse guard into existing hooks instead of
 * replacing the whole array. Entries previously installed by UCGF (they
 * reference pre-tool-guard.mjs) are replaced in place, everything else stays.
 */
function mergePreToolUseGuard(
  existing: Record<string, unknown>,
  matcher: string,
  command: string,
): void {
  const hooks = (existing.hooks as Record<string, unknown> | undefined) ?? {};
  const current = Array.isArray(hooks.PreToolUse) ? (hooks.PreToolUse as unknown[]) : [];
  const others = current.filter((entry) => {
    try {
      return !JSON.stringify(entry).includes("pre-tool-guard.mjs");
    } catch {
      return true;
    }
  });
  hooks.PreToolUse = [...others, { matcher, hooks: [{ type: "command", command }] }];
  existing.hooks = hooks;
}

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
    const existing = readJsonObjectConfig(claudeSettingsPath);
    mergePreToolUseGuard(existing, "Write|Edit|MultiEdit|Bash|PowerShell", command);
    fs.writeFileSync(claudeSettingsPath, JSON.stringify(existing, null, 2) + "\n", "utf8");
    configsWritten.push(".claude/settings.json");
  }

  if (host === "all" || host === "codex") {
    const codexHooksPath = path.join(workspaceRoot, ".codex", "hooks.json");
    fs.mkdirSync(path.dirname(codexHooksPath), { recursive: true });
    const existing = readJsonObjectConfig(codexHooksPath);
    mergePreToolUseGuard(
      existing,
      "Write|Edit|MultiEdit|apply_patch|write_file|edit_file|Bash|PowerShell|shell",
      command,
    );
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
