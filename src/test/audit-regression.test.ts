import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { CodeGraphAdapter } from "../adapters/codegraph-adapter.js";
import { getDiffSha256, getPolicySha256, getProjectId } from "../adapters/git-utils.js";
import { KnownsAdapter } from "../adapters/knowns-adapter.js";
import { installHostHooks } from "../kernel/host-hooks.js";
import { MemoryStore } from "../memory/memory-store.js";
import { loadPolicy } from "../kernel/policy-loader.js";
import { runVerifyGate } from "../verifier/verify-gate.js";

test("UCGF-001: getDiffSha256 changes when an untracked file content changes", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-rt001-"));
  try {
    execFileSync("git", ["init"], { cwd: tmp, stdio: "ignore" });
    const f = path.join(tmp, "untracked.ts");
    fs.writeFileSync(f, "export const v = 1;\n", "utf8");
    const h1 = getDiffSha256(tmp);
    fs.writeFileSync(f, "export const v = 2;\n", "utf8");
    const h2 = getDiffSha256(tmp);
    assert.notEqual(h1, h2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("UCGF-002 & UCGF-004: `ucgf serve` starts MCP server and enforces HIGH_RISK governance precondition", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-rt002-"));
  const cliEntry = path.resolve("dist/cli/index.js");
  fs.mkdirSync(path.join(tmp, ".ucgf"), { recursive: true });
  fs.writeFileSync(
    path.join(tmp, ".ucgf", "policy.json"),
    JSON.stringify({
      version: "1.0",
      workspace_root: ".",
      offline_only: true,
      token_budget_default: 2000,
      sensitive_paths: [".env"],
      risk_rules: [
        { profile: "HIGH_RISK", patterns: ["**/auth/**"] },
        { profile: "STANDARD", patterns: ["**/*"] },
      ],
      allowed_verify_commands: {},
      required_checks_by_profile: {
        READ_ONLY: [],
        LOW_RISK: [],
        STANDARD: [],
        HIGH_RISK: [],
        CRITICAL: [],
      },
    }),
    "utf8",
  );

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [cliEntry, "serve"],
    env: { ...process.env, UCGF_WORKSPACE: tmp },
  });
  const client = new Client({ name: "ucgf-serve-test", version: "1.0.0" });
  const parse = (res: Awaited<ReturnType<typeof client.callTool>>) =>
    JSON.parse((res.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      error_code: string | null;
    };

  try {
    await client.connect(transport);
    const listed = await client.listTools();
    assert.equal(listed.tools.length, 6);

    // HIGH_RISK without task_id or prior impact_check -> BLOCKED
    const blocked = parse(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: { path: "src/auth/login.ts", content: "export const a = 1;\n", create_only: true },
      }),
    );
    assert.equal(blocked.status, "blocked");
    assert.equal(blocked.error_code, "GOVERNANCE_PRECONDITION_FAILED");
    assert.equal(fs.existsSync(path.join(tmp, "src/auth/login.ts")), false);

    // issue #1: impact_check alone is self-service and must NOT authorize HIGH_RISK
    await client.callTool({
      name: "ucgf_impact_check",
      arguments: { targets: ["src/auth/login.ts"] },
    });
    const impactOnly = parse(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: { path: "src/auth/login.ts", content: "export const a = 1;\n", create_only: true },
      }),
    );
    assert.equal(impactOnly.status, "blocked");
    assert.equal(impactOnly.error_code, "GOVERNANCE_PRECONDITION_FAILED");

    // A valid approved task + revision-bound impact_check -> ALLOWED
    fs.mkdirSync(path.join(tmp, ".knowns", "tasks"), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, ".knowns", "tasks", "t1.md"),
      "---\nid: t1\ntitle: Auth change\nstatus: approved\n---\n",
      "utf8",
    );
    const allowed = parse(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: {
          path: "src/auth/login.ts",
          content: "export const a = 1;\n",
          create_only: true,
          task_id: "t1",
        },
      }),
    );
    assert.equal(allowed.status, "ok");
  } finally {
    await client.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("UCGF-003 & UCGF-007: writeHostConfigs points to installationRoot and compileRules preserves user content", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-rt003-"));
  try {
    fs.writeFileSync(path.join(tmp, "AGENTS.md"), "# User Custom Rules\n\nKeep me.\n", "utf8");
    const knowns = new KnownsAdapter(tmp);
    knowns.writeHostConfigs("claude");
    const mcpCfg = JSON.parse(fs.readFileSync(path.join(tmp, ".mcp.json"), "utf8")) as {
      mcpServers: { ucgf: { args: string[]; env: { UCGF_WORKSPACE: string } } };
    };
    const serverPath = mcpCfg.mcpServers.ucgf.args[0]!;
    assert.ok(fs.existsSync(serverPath));
    assert.ok(!serverPath.startsWith(tmp));
    assert.equal(mcpCfg.mcpServers.ucgf.env.UCGF_WORKSPACE, path.resolve(tmp));

    knowns.compileRules();
    const agents = fs.readFileSync(path.join(tmp, "AGENTS.md"), "utf8");
    assert.match(agents, /User Custom Rules/);
    assert.match(agents, /Keep me\./);
    assert.match(agents, /<!-- UCGF:START -->/);
    assert.match(agents, /<!-- UCGF:END -->/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("UCGF-005: Codex hooks.json uses hooks.PreToolUse nested handler schema", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-rt005-"));
  try {
    installHostHooks(tmp, "codex");
    const parsed = JSON.parse(fs.readFileSync(path.join(tmp, ".codex", "hooks.json"), "utf8")) as {
      hooks: { PreToolUse: Array<{ matcher: string; hooks: Array<{ type: string; command: string }> }> };
    };
    assert.ok(Array.isArray(parsed.hooks.PreToolUse));
    assert.equal(parsed.hooks.PreToolUse[0]!.hooks[0]!.type, "command");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("UCGF-006: CodeGraphAdapter re-indexes when working-tree file changes without HEAD change", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-rt006-"));
  try {
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src/a.ts"), "export const a = 1;\n", "utf8");
    const cg = new CodeGraphAdapter(tmp);
    assert.deepEqual(cg.getSymbols("src/a.ts", "same-sha").map((s) => s.name), ["a"]);

    fs.writeFileSync(path.join(tmp, "src/a.ts"), "export const a = 1;\nexport const b = 2;\n", "utf8");
    assert.deepEqual(cg.getSymbols("src/a.ts", "same-sha").map((s) => s.name), ["a", "b"]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("UCGF-009 & UCGF-010: WAL-safe backupTo and recallLastVerifiedState outcome filtering", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-rt009-"));
  try {
    const dbPath = path.join(tmp, "ucgf.db");
    const backupPath = path.join(tmp, "backup.db");
    const store = new MemoryStore(dbPath);
    store.recordEvent({
      run_id: "r1",
      agent_id: "a1",
      project_id: "p1",
      git_sha: "s1",
      tool_name: "ucgf_verify_gate",
      outcome: "ok",
      diff_sha256: "good_hash",
    });
    store.recordEvent({
      run_id: "r2",
      agent_id: "a1",
      project_id: "p1",
      git_sha: "s2",
      tool_name: "ucgf_verify_gate",
      outcome: "blocked",
      diff_sha256: "bad_hash",
    });
    assert.equal(store.recallLastVerifiedState("p1")?.diff_sha256, "good_hash");
    assert.equal(store.recallLastGateAttempt("p1")?.diff_sha256, "bad_hash");

    store.backupTo(backupPath);
    store.close();

    const restored = new MemoryStore(backupPath);
    assert.equal(restored.integrityCheck(), true);
    assert.equal(restored.recallLastVerifiedState("p1")?.diff_sha256, "good_hash");
    restored.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("POST-001: fake task_id cannot bypass HIGH_RISK/CRITICAL write gate", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-post001-"));
  const cliEntry = path.resolve("dist/cli/index.js");
  fs.mkdirSync(path.join(tmp, ".ucgf"), { recursive: true });
  fs.mkdirSync(path.join(tmp, ".knowns", "tasks"), { recursive: true });
  fs.writeFileSync(
    path.join(tmp, ".ucgf", "policy.json"),
    JSON.stringify({
      version: "1.0",
      workspace_root: ".",
      offline_only: true,
      token_budget_default: 2000,
      sensitive_paths: [".env"],
      risk_rules: [
        { profile: "CRITICAL", patterns: ["**/*.sql"] },
        { profile: "HIGH_RISK", patterns: ["**/auth/**"] },
        { profile: "STANDARD", patterns: ["**/*"] },
      ],
      allowed_verify_commands: {},
      required_checks_by_profile: {
        READ_ONLY: [],
        LOW_RISK: [],
        STANDARD: [],
        HIGH_RISK: [],
        CRITICAL: [],
      },
    }),
    "utf8",
  );
  fs.writeFileSync(
    path.join(tmp, ".knowns", "tasks", "approved_task.md"),
    "---\nid: approved_task\ntitle: Approved schema task\nstatus: approved\n---\n\nApproved.\n",
    "utf8",
  );

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [cliEntry, "serve"],
    env: { ...process.env, UCGF_WORKSPACE: tmp },
  });
  const client = new Client({ name: "ucgf-post001", version: "1.0.0" });
  const parse = (res: Awaited<ReturnType<typeof client.callTool>>) =>
    JSON.parse((res.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      error_code: string | null;
    };

  try {
    await client.connect(transport);
    // Fake task_id on HIGH_RISK -> BLOCKED
    const fakeRes = parse(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: {
          path: "src/auth/guard.ts",
          content: "export const g = 1;\n",
          create_only: true,
          task_id: "nonexistent_fake_task",
        },
      }),
    );
    assert.equal(fakeRes.status, "blocked");
    assert.equal(fakeRes.error_code, "GOVERNANCE_PRECONDITION_FAILED");

    // Real approved task on CRITICAL WITHOUT impact_check -> BLOCKED
    const critNoImpact = parse(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: {
          path: "db/init.sql",
          content: "SELECT 1;\n",
          create_only: true,
          task_id: "approved_task",
        },
      }),
    );
    assert.equal(critNoImpact.status, "blocked");
    assert.equal(critNoImpact.error_code, "GOVERNANCE_PRECONDITION_FAILED");

    // Real approved task + revision-bound impact_check on CRITICAL -> ALLOWED
    await client.callTool({
      name: "ucgf_impact_check",
      arguments: { targets: ["db/init.sql"] },
    });
    const critOk = parse(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: {
          path: "db/init.sql",
          content: "SELECT 1;\n",
          create_only: true,
          task_id: "approved_task",
        },
      }),
    );
    assert.equal(critOk.status, "ok");
  } finally {
    await client.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("POST-002 & POST-003: pre-commit hook uses install root and policy change invalidates snapshot digest", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-post002-"));
  const cliEntry = path.resolve("dist/cli/index.js");
  try {
    execFileSync("git", ["init"], { cwd: tmp, stdio: "ignore" });
    execFileSync(process.execPath, [cliEntry, "init"], {
      cwd: tmp,
      env: { ...process.env, UCGF_WORKSPACE: tmp },
      stdio: "ignore",
    });
    execFileSync(process.execPath, [cliEntry, "install-hooks", "--host", "all"], {
      cwd: tmp,
      env: { ...process.env, UCGF_WORKSPACE: tmp },
      stdio: "ignore",
    });

    const hookText = fs.readFileSync(path.join(tmp, ".git", "hooks", "pre-commit"), "utf8");
    assert.ok(hookText.includes("UCGF_WORKSPACE="));
    assert.ok(hookText.includes(path.resolve("dist/cli/index.js").replace(/\\/g, "/")));

    const policyPath = path.join(tmp, ".ucgf", "policy.json");
    const d1 = getDiffSha256(tmp);
    const policy = JSON.parse(fs.readFileSync(policyPath, "utf8")) as Record<string, unknown>;
    policy.token_budget_default = 3000;
    fs.writeFileSync(policyPath, JSON.stringify(policy, null, 2) + "\n", "utf8");
    const d2 = getDiffSha256(tmp);
    assert.notEqual(d1, d2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("POST-004: host hook blocks shell --no-verify and sensitive path commands", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-post004-"));
  try {
    const installed = installHostHooks(tmp, "claude");
    const script = path.join(tmp, installed.script_path);
    const run = (payload: unknown): number => {
      try {
        execFileSync(process.execPath, [script], {
          input: JSON.stringify(payload),
          env: { ...process.env, UCGF_WORKSPACE: tmp },
          stdio: ["pipe", "pipe", "pipe"],
        });
        return 0;
      } catch (err: unknown) {
        return (err as { status?: number }).status ?? 1;
      }
    };
    assert.equal(run({ tool_input: { command: "git commit --no-verify -m x" } }), 2);
    assert.equal(run({ tool_input: { command: "cat .env" } }), 2);
    assert.equal(run({ tool_input: { command: "npm test" } }), 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("P1-A: CodeGraphAdapter invalidates on same-size, same-mtime content change", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-p1a-"));
  try {
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    const file = path.join(tmp, "src/s.ts");
    const fixedTime = new Date("2026-01-01T00:00:00.000Z");
    fs.writeFileSync(file, "export const aaa = 1;\n", "utf8");
    fs.utimesSync(file, fixedTime, fixedTime);

    const cg = new CodeGraphAdapter(tmp);
    assert.deepEqual(cg.getSymbols("src/s.ts", "s1").map((s) => s.name), ["aaa"]);

    // Same byte length, exact same mtime -> content hash still catches the change
    fs.writeFileSync(file, "export const bbb = 1;\n", "utf8");
    fs.utimesSync(file, fixedTime, fixedTime);
    assert.deepEqual(cg.getSymbols("src/s.ts", "s1").map((s) => s.name), ["bbb"]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("POST-001-b: a stale (different-revision) impact_check does not authorize a HIGH_RISK write", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-post001b-"));
  const cliEntry = path.resolve("dist/cli/index.js");
  fs.mkdirSync(path.join(tmp, ".ucgf"), { recursive: true });
  fs.writeFileSync(
    path.join(tmp, ".ucgf", "policy.json"),
    JSON.stringify({
      version: "1.0",
      workspace_root: ".",
      offline_only: true,
      token_budget_default: 2000,
      sensitive_paths: [".env"],
      risk_rules: [
        { profile: "HIGH_RISK", patterns: ["**/auth/**"] },
        { profile: "STANDARD", patterns: ["**/*"] },
      ],
      allowed_verify_commands: {},
      required_checks_by_profile: {
        READ_ONLY: [],
        LOW_RISK: [],
        STANDARD: [],
        HIGH_RISK: [],
        CRITICAL: [],
      },
    }),
    "utf8",
  );

  fs.mkdirSync(path.join(tmp, ".knowns", "tasks"), { recursive: true });
  fs.writeFileSync(
    path.join(tmp, ".knowns", "tasks", "auth_task.md"),
    "---\nid: auth_task\ntitle: Auth change\nstatus: approved\n---\n",
    "utf8",
  );

  // Pre-seed an impact_check event bound to a DIFFERENT (stale) git revision.
  const seededDb = new MemoryStore(path.join(tmp, ".ucgf", "ucgf.db"));
  seededDb.recordEvent({
    run_id: "seed-run",
    agent_id: "audit",
    project_id: getProjectId(tmp),
    git_sha: "STALE_REVISION_SHA",
    tool_name: "ucgf_impact_check",
    files: ["src/auth/guard.ts"],
    outcome: "ok",
  });
  seededDb.close();

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [cliEntry, "serve"],
    env: { ...process.env, UCGF_WORKSPACE: tmp },
  });
  const client = new Client({ name: "ucgf-post001b", version: "1.0.0" });
  const parse = (res: Awaited<ReturnType<typeof client.callTool>>) =>
    JSON.parse((res.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      error_code: string | null;
    };

  try {
    await client.connect(transport);

    // Stale-revision impact event alone must NOT authorize a HIGH_RISK write.
    const staleBlocked = parse(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: {
          path: "src/auth/guard.ts",
          content: "export const g = 1;\n",
          create_only: true,
          task_id: "auth_task",
        },
      }),
    );
    assert.equal(staleBlocked.status, "blocked");
    assert.equal(staleBlocked.error_code, "GOVERNANCE_PRECONDITION_FAILED");
    assert.equal(fs.existsSync(path.join(tmp, "src/auth/guard.ts")), false);

    // A live impact_check on the CURRENT revision then authorizes the write.
    await client.callTool({
      name: "ucgf_impact_check",
      arguments: { targets: ["src/auth/guard.ts"] },
    });
    const allowed = parse(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: {
          path: "src/auth/guard.ts",
          content: "export const g = 1;\n",
          create_only: true,
          task_id: "auth_task",
        },
      }),
    );
    assert.equal(allowed.status, "ok");
  } finally {
    await client.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("POST-003-d: runVerifyGate fails closed when the policy revision it loaded under has changed", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-post003d-"));
  try {
    fs.mkdirSync(path.join(tmp, ".ucgf"), { recursive: true });
    const policyJson = {
      version: "1.0",
      workspace_root: ".",
      offline_only: true,
      token_budget_default: 2000,
      sensitive_paths: [".env"],
      risk_rules: [{ profile: "STANDARD", patterns: ["**/*"] }],
      allowed_verify_commands: {},
      required_checks_by_profile: {
        READ_ONLY: [],
        LOW_RISK: [],
        STANDARD: [],
        HIGH_RISK: [],
        CRITICAL: [],
      },
    };
    fs.writeFileSync(
      path.join(tmp, ".ucgf", "policy.json"),
      JSON.stringify(policyJson, null, 2) + "\n",
      "utf8",
    );
    const loaded = loadPolicy(tmp);

    // Legacy call without expectedPolicySha keeps previous behavior: READY.
    const legacy = runVerifyGate({
      workspaceRoot: tmp,
      policy: loaded,
      requestedProfile: "READ_ONLY",
    });
    assert.equal(legacy.verdict, "READY");

    // expectedPolicySha no longer matches the file on disk -> INCOMPLETE and
    // checks are skipped entirely (never executed under a stale rule set).
    const drifted = runVerifyGate({
      workspaceRoot: tmp,
      policy: loaded,
      requestedProfile: "READ_ONLY",
      expectedPolicySha: "STALE_LOADED_HASH",
    });
    assert.equal(drifted.verdict, "INCOMPLETE");
    assert.ok(drifted.missing_requirements.includes("policy_changed_requires_restart"));
    assert.deepEqual(drifted.results, []);

    // Control: matching hash produces the normal READY verdict.
    const fresh = runVerifyGate({
      workspaceRoot: tmp,
      policy: loaded,
      requestedProfile: "READ_ONLY",
      expectedPolicySha: getPolicySha256(tmp),
    });
    assert.equal(fresh.verdict, "READY");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("POST-003-b: context_brief reports last verified state as invalid once the workspace/policy snapshot changes", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-post003b-"));
  const cliEntry = path.resolve("dist/cli/index.js");
  // Untracked-file coverage in the snapshot digest requires a Git repository
  // (mirrors production: .ucgf/ ignored, so db/audit/evidence never pollute it).
  execFileSync("git", ["init"], { cwd: tmp, stdio: "ignore" });
  fs.writeFileSync(path.join(tmp, ".gitignore"), ".ucgf/\n", "utf8");
  fs.mkdirSync(path.join(tmp, ".ucgf"), { recursive: true });
  fs.writeFileSync(
    path.join(tmp, ".ucgf", "policy.json"),
    JSON.stringify({
      version: "1.0",
      workspace_root: ".",
      offline_only: true,
      token_budget_default: 2000,
      sensitive_paths: [".env"],
      risk_rules: [{ profile: "STANDARD", patterns: ["**/*"] }],
      allowed_verify_commands: {},
      required_checks_by_profile: {
        READ_ONLY: [],
        LOW_RISK: [],
        STANDARD: [],
        HIGH_RISK: [],
        CRITICAL: [],
      },
    }),
    "utf8",
  );

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [cliEntry, "serve"],
    env: { ...process.env, UCGF_WORKSPACE: tmp },
  });
  const client = new Client({ name: "ucgf-post003b", version: "1.0.0" });
  const briefValid = async (): Promise<boolean> => {
    const res = await client.callTool({ name: "ucgf_context_brief", arguments: {} });
    const envelope = JSON.parse((res.content as Array<{ text: string }>)[0]!.text) as {
      data: { last_verified_state_currently_valid: boolean };
    };
    return envelope.data.last_verified_state_currently_valid;
  };

  try {
    await client.connect(transport);

    // Before any verify: no verified state -> currently valid is false.
    assert.equal(await briefValid(), false);

    // READY verify with no required checks records an ok event bound to the snapshot digest.
    await client.callTool({
      name: "ucgf_verify_gate",
      arguments: { risk_profile: "READ_ONLY" },
    });
    assert.equal(await briefValid(), true);

    // Workspace content change (new untracked file) flips the snapshot digest -> stale.
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src", "new.txt"), "changed\n", "utf8");
    assert.equal(await briefValid(), false);

    // Policy change alone also invalidates the previous claim (policy hash is bound in the digest).
    await client.callTool({
      name: "ucgf_verify_gate",
      arguments: { risk_profile: "READ_ONLY" },
    });
    assert.equal(await briefValid(), true);
    const policyPath = path.join(tmp, ".ucgf", "policy.json");
    const policy = JSON.parse(fs.readFileSync(policyPath, "utf8")) as Record<string, unknown>;
    policy.token_budget_default = 3000;
    fs.writeFileSync(policyPath, JSON.stringify(policy, null, 2) + "\n", "utf8");
    assert.equal(await briefValid(), false);
  } finally {
    await client.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("POST-003-c: policy changed while the MCP server runs fails closed (no READY under a stale policy)", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-post003c-"));
  const cliEntry = path.resolve("dist/cli/index.js");
  execFileSync("git", ["init"], { cwd: tmp, stdio: "ignore" });
  fs.writeFileSync(path.join(tmp, ".gitignore"), ".ucgf/\n", "utf8");
  fs.mkdirSync(path.join(tmp, ".ucgf"), { recursive: true });
  fs.writeFileSync(
    path.join(tmp, ".ucgf", "policy.json"),
    JSON.stringify({
      version: "1.0",
      workspace_root: ".",
      offline_only: true,
      token_budget_default: 2000,
      sensitive_paths: [".env"],
      risk_rules: [
        { profile: "HIGH_RISK", patterns: ["**/auth/**"] },
        { profile: "STANDARD", patterns: ["**/*"] },
      ],
      allowed_verify_commands: {},
      required_checks_by_profile: {
        READ_ONLY: [],
        LOW_RISK: [],
        STANDARD: [],
        HIGH_RISK: [],
        CRITICAL: [],
      },
    }),
    "utf8",
  );

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [cliEntry, "serve"],
    env: { ...process.env, UCGF_WORKSPACE: tmp },
  });
  const client = new Client({ name: "ucgf-post003c", version: "1.0.0" });
  const parse = (res: Awaited<ReturnType<typeof client.callTool>>) =>
    JSON.parse((res.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      error_code: string | null;
      data?: { last_verified_state_currently_valid?: boolean };
    };

  try {
    await client.connect(transport);

    // Baseline: READY under the policy revision loaded at server start.
    const baseline = parse(
      await client.callTool({
        name: "ucgf_verify_gate",
        arguments: { risk_profile: "READ_ONLY" },
      }),
    );
    assert.equal(baseline.status, "ok");

    // Change policy while the server is still running.
    const policyPath = path.join(tmp, ".ucgf", "policy.json");
    const policy = JSON.parse(fs.readFileSync(policyPath, "utf8")) as Record<string, unknown>;
    policy.token_budget_default = 3000;
    fs.writeFileSync(policyPath, JSON.stringify(policy, null, 2) + "\n", "utf8");

    // verify_gate must FAIL CLOSED — never READY under the stale in-memory policy.
    const drifted = parse(
      await client.callTool({
        name: "ucgf_verify_gate",
        arguments: { risk_profile: "READ_ONLY" },
      }),
    );
    assert.equal(drifted.status, "blocked");
    assert.equal(drifted.error_code, "POLICY_CHANGED_REQUIRES_RESTART");

    // safe_write on a HIGH_RISK file must fail closed too.
    const driftedWrite = parse(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: {
          path: "src/auth/login.ts",
          content: "export const a = 1;\n",
          create_only: true,
        },
      }),
    );
    assert.equal(driftedWrite.status, "blocked");
    assert.equal(driftedWrite.error_code, "POLICY_CHANGED_REQUIRES_RESTART");

    // impact_check must refuse to classify under a drifted policy revision.
    const driftedImpact = parse(
      await client.callTool({
        name: "ucgf_impact_check",
        arguments: { targets: ["src/auth/login.ts"] },
      }),
    );
    assert.equal(driftedImpact.status, "blocked");
    assert.equal(driftedImpact.error_code, "POLICY_CHANGED_REQUIRES_RESTART");

    // No READY evidence was recorded under the drifted revision: the last verified
    // state still points at the baseline digest, which no longer matches.
    const brief = await client.callTool({ name: "ucgf_context_brief", arguments: {} });
    const envelope = JSON.parse((brief.content as Array<{ text: string }>)[0]!.text) as {
      data: { last_verified_state_currently_valid: boolean };
    };
    assert.equal(envelope.data.last_verified_state_currently_valid, false);
  } finally {
    await client.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
