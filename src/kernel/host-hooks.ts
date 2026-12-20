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
  // Gap 2 (post-#17): files INSIDE .git/hooks (e.g. .git/hooks/pre-commit) must match too.
  /(^|[\\\\/\\s"'=])\\.git[\\\\/](config|hooks|HEAD)([\\\\/\\s"']|$)/i,
  // Governance-protected paths: an agent must not disable or rewrite its own guard/policy.
  /(^|[\\\\/\\s"'=])\\.claude[\\\\/]settings(\\.local)?\\.json(\\s|"|'|$)/i,
  /(^|[\\\\/\\s"'=])\\.codex[\\\\/](hooks\\.json|config\\.toml)(\\s|"|'|$)/i,
  /(^|[\\\\/\\s"'=])\\.ucgf[\\\\/](policy\\.json|hooks|audit|backups)/i,
  /(^|[\\\\/\\s"'=])\\.knowns[\\\\/]tasks([\\\\/\\s"']|$)/i,
  /(^|[\\\\/\\s"'=])\\.mcp\\.json(\\s|"|'|$)/i,
  /(^|[\\\\/\\s"'=])\\.cursor[\\\\/]mcp\\.json(\\s|"|'|$)/i,
  /(^|[\\\\/\\s"'=])opencode\\.jsonc?(\\s|"|'|$)/i,
];

// Gap 2 (post-#17): a protected directory used as an operand by itself
// ("cd .claude", "cd .claude/.", "pushd .knowns", "rm -rf .ucgf/") lets the next command use a
// relative path that no file pattern above can see. Paths inside these dirs are
// still judged by SENSITIVE_RE, so ".knowns/decisions/x.md" stays usable.
const PROTECTED_DIR_OPERAND_RE =
  /(^|[\\\\/\\s"'=;&|(<>])\\.(git|ucgf|knowns|claude|codex|cursor)(?:[\\\\/]+\\.?)*(?=[\\s"';&|)<>]|$)/i;

// git accepts any unambiguous prefix of a long option, so "--no-veri" is
// --no-verify. "--no-ver" is ambiguous today (--no-verbose) but blocked too.
const NO_VERIFY_RE = /--no-ver(?:i|if|ify)?(?![\\w-])/i;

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
  // issue #7: cover --no-verify, its short form 'git commit -n' (including quoted
  // arguments such as '-n'), and hooksPath overrides.
  const normalizedCommand = commandStr.replace(/["']/g, " ");
  // Shell quoting/escaping can split a name (.cl''aude, .git/ho""oks, .cl\\aude);
  // match against both the raw command (keeps Windows "\\" separators) and a
  // copy with quotes, backticks and backslashes removed.
  const splicedCommand = commandStr.replace(/["'\\\\\`]/g, "");
  const commandViews = [commandStr, splicedCommand];
  if (
    NO_VERIFY_RE.test(normalizedCommand) ||
    /\\bgit\\b[^\\n]*\\bcommit\\b[^\\n]*\\s-[A-Za-z]*n[A-Za-z]*(?=\\s|$)/i.test(normalizedCommand) ||
    /\\bcore\\.hooksPath\\b/i.test(normalizedCommand)
  ) {
    console.error("[ucgf-guard] BLOCKED hook bypass attempt in shell command");
    process.exit(2);
  }
  if (commandViews.some((view) => PROTECTED_DIR_OPERAND_RE.test(view))) {
    console.error(\`[ucgf-guard] BLOCKED shell operand is a protected directory: \${commandStr.slice(0, 120)}\`);
    process.exit(2);
  }
  for (const re of SENSITIVE_RE) {
    if (commandViews.some((view) => re.test(view))) {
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

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function readJsonObjectConfig(filePath: string): Record<string, unknown> {
  if (!fs.existsSync(filePath)) return {};
  let parsed: unknown;
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    if (!raw.trim()) return {};
    parsed = JSON.parse(raw);
  } catch (err) {
    // issue #7: never reset an unparseable user config to {} (loses all settings).
    throw new Error(
      `Refusing to overwrite unparseable config ${filePath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!isPlainRecord(parsed)) {
    throw new Error(`Refusing to overwrite non-object config ${filePath}`);
  }
  return parsed;
}

/**
 * issue #7: merge the UCGF PreToolUse guard into existing hooks instead of
 * replacing the whole array. Only handlers referencing pre-tool-guard.mjs are
 * removed; other handlers in the same grouped entry and all unrelated entries
 * are preserved.
 */
function mergePreToolUseGuard(
  existing: Record<string, unknown>,
  matcher: string,
  command: string,
  sourcePath: string,
): void {
  let hooks: Record<string, unknown>;
  if (existing.hooks === undefined) {
    hooks = {};
  } else if (isPlainRecord(existing.hooks)) {
    hooks = existing.hooks;
  } else {
    throw new Error(
      `Refusing to overwrite non-object hooks value in ${sourcePath} (expected a JSON object)`,
    );
  }
  let current: unknown[];
  if (hooks.PreToolUse === undefined) {
    current = [];
  } else if (Array.isArray(hooks.PreToolUse)) {
    current = hooks.PreToolUse;
  } else {
    throw new Error(
      `Refusing to overwrite non-array hooks.PreToolUse in ${sourcePath} (expected a JSON array)`,
    );
  }
  const others: unknown[] = [];
  for (const entry of current) {
    if (!isPlainRecord(entry) || !Array.isArray(entry.hooks)) {
      others.push(entry);
      continue;
    }
    const remainingHandlers = entry.hooks.filter((handler) => {
      if (!isPlainRecord(handler)) return true;
      return !(
        typeof handler.command === "string" && handler.command.includes("pre-tool-guard.mjs")
      );
    });
    if (remainingHandlers.length > 0) {
      others.push({ ...entry, hooks: remainingHandlers });
    }
  }
  hooks.PreToolUse = [...others, { matcher, hooks: [{ type: "command", command }] }];
  existing.hooks = hooks;
}

export function installHostHooks(
  workspaceRoot: string,
  host: "all" | "claude" | "codex" = "all",
): { script_path: string; configs_written: string[] } {
  const hookDir = path.join(workspaceRoot, ".ucgf", "hooks");
  const scriptPath = path.join(hookDir, "pre-tool-guard.mjs");
  const command = `node "${scriptPath}"`;
  const prepared: Array<{ rel: string; absPath: string; content: string }> = [];

  // Preflight every requested config before writing anything so an invalid
  // second file does not leave the first one rewritten.
  if (host === "all" || host === "claude") {
    const claudeSettingsPath = path.join(workspaceRoot, ".claude", "settings.json");
    const existing = readJsonObjectConfig(claudeSettingsPath);
    mergePreToolUseGuard(
      existing,
      "Write|Edit|MultiEdit|Bash|PowerShell",
      command,
      claudeSettingsPath,
    );
    prepared.push({
      rel: ".claude/settings.json",
      absPath: claudeSettingsPath,
      content: JSON.stringify(existing, null, 2) + "\n",
    });
  }

  if (host === "all" || host === "codex") {
    const codexHooksPath = path.join(workspaceRoot, ".codex", "hooks.json");
    const existing = readJsonObjectConfig(codexHooksPath);
    mergePreToolUseGuard(
      existing,
      "Write|Edit|MultiEdit|apply_patch|write_file|edit_file|Bash|PowerShell|shell",
      command,
      codexHooksPath,
    );
    prepared.push({
      rel: ".codex/hooks.json",
      absPath: codexHooksPath,
      content: JSON.stringify(existing, null, 2) + "\n",
    });
  }

  fs.mkdirSync(hookDir, { recursive: true });
  fs.writeFileSync(scriptPath, GUARD_SCRIPT_SOURCE, { encoding: "utf8", mode: 0o755 });
  const configsWritten: string[] = [];
  for (const item of prepared) {
    fs.mkdirSync(path.dirname(item.absPath), { recursive: true });
    fs.writeFileSync(item.absPath, item.content, "utf8");
    configsWritten.push(item.rel);
  }

  return {
    script_path: path.relative(workspaceRoot, scriptPath).replace(/\\/g, "/"),
    configs_written: configsWritten,
  };
}

export function detectHostHooks(workspaceRoot: string): {
  guard_script: boolean;
  guard_script_current: boolean;
  claude_hook: boolean;
  codex_hook: boolean;
} {
  const guardPath = path.join(workspaceRoot, ".ucgf", "hooks", "pre-tool-guard.mjs");
  const guardScript = fs.existsSync(guardPath);
  // Gap 1 (post-#17): the guard is a generated file; a repo that ran
  // install-hooks before a guard fix keeps the old, weaker script forever.
  const guardScriptCurrent = guardScript && fs.readFileSync(guardPath, "utf8") === GUARD_SCRIPT_SOURCE;
  const claudePath = path.join(workspaceRoot, ".claude", "settings.json");
  const claudeHook =
    fs.existsSync(claudePath) &&
    fs.readFileSync(claudePath, "utf8").includes("pre-tool-guard.mjs");
  const codexPath = path.join(workspaceRoot, ".codex", "hooks.json");
  const codexHook =
    fs.existsSync(codexPath) &&
    fs.readFileSync(codexPath, "utf8").includes("pre-tool-guard.mjs");
  return {
    guard_script: guardScript,
    guard_script_current: guardScriptCurrent,
    claude_hook: claudeHook,
    codex_hook: codexHook,
  };
}
