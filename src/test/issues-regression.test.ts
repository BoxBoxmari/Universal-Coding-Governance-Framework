import assert from "node:assert/strict";
import { execFile, execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { CodeGraphAdapter } from "../adapters/codegraph-adapter.js";
import { getChangedFiles, getDiffSha256 } from "../adapters/git-utils.js";
import { KnownsAdapter } from "../adapters/knowns-adapter.js";
import type { PolicyConfig, RiskProfile } from "../contracts/types.js";
import { AuditLogger } from "../kernel/audit-logger.js";
import { installHostHooks } from "../kernel/host-hooks.js";
import { isRiskProfile, maxRisk } from "../kernel/risk-classifier.js";
import { matchGlob } from "../kernel/scope-guard.js";
import { MemoryStore } from "../memory/memory-store.js";
import { runDeterministicBenchmark as runDeterministicBenchmarkForTest } from "../ops/benchmark.js";
import { assertSafeBundleTarget } from "../ops/release-tools.js";
import { runVerifyGate } from "../verifier/verify-gate.js";

const CLI_ENTRY = path.resolve("dist/cli/index.js");

function makePolicy(overrides: Partial<PolicyConfig> = {}): PolicyConfig {
  return {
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
    ...overrides,
  };
}

function writePolicy(root: string, policy: PolicyConfig = makePolicy()): void {
  fs.mkdirSync(path.join(root, ".ucgf"), { recursive: true });
  fs.writeFileSync(
    path.join(root, ".ucgf", "policy.json"),
    JSON.stringify(policy, null, 2) + "\n",
    "utf8",
  );
}

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

test("issue #1/#2: default sensitive paths, policy write refusal, exact impact match, only approved tasks", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue1-"));
  try {
    git(tmp, ["init"]);
    git(tmp, ["config", "user.email", "test@example.com"]);
    git(tmp, ["config", "user.name", "Test"]);

    // Default init policy protects governance files and .gitignore runtime artifacts (#10)
    execFileSync(process.execPath, [CLI_ENTRY, "init"], {
      cwd: tmp,
      env: { ...process.env, UCGF_WORKSPACE: tmp },
      stdio: "ignore",
    });
    const defaultPolicy = JSON.parse(
      fs.readFileSync(path.join(tmp, ".ucgf", "policy.json"), "utf8"),
    ) as PolicyConfig;
    for (const p of [".ucgf/**", ".knowns/tasks/**", ".claude/**", ".codex/**", ".cursor/**", ".github/**", ".git/**"]) {
      assert.ok(defaultPolicy.sensitive_paths.includes(p), `missing default sensitive path ${p}`);
    }

    // Use a custom policy WITHOUT .ucgf/** to prove the explicit policy-write refusal.
    writePolicy(tmp);
    fs.mkdirSync(path.join(tmp, ".knowns", "tasks"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".knowns", "tasks", "draft.md"), "hello\n", "utf8");
    fs.writeFileSync(
      path.join(tmp, ".knowns", "tasks", "progress.md"),
      "---\nid: progress\ntitle: WIP\nstatus: in_progress\n---\n",
      "utf8",
    );
    fs.writeFileSync(
      path.join(tmp, ".knowns", "tasks", "approved.md"),
      "---\nid: approved\ntitle: Approved\nstatus: approved\n---\n",
      "utf8",
    );
    const policyBefore = fs.readFileSync(path.join(tmp, ".ucgf", "policy.json"), "utf8");

    // #2: frontmatter-less task defaults to draft
    const knowns = new KnownsAdapter(tmp);
    const draft = knowns.listItems("task").find((t) => t.id === "draft");
    assert.equal(draft?.status, "draft");

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [CLI_ENTRY, "serve"],
      env: { ...process.env, UCGF_WORKSPACE: tmp },
    });
    const client = new Client({ name: "ucgf-issue1-test", version: "1.0.0" });
    const parse = (res: Awaited<ReturnType<typeof client.callTool>>) =>
      JSON.parse((res.content as Array<{ text: string }>)[0]!.text) as {
        status: string;
        error_code: string | null;
      };
    const write = (target: string, taskId?: string) =>
      client.callTool({
        name: "ucgf_safe_write",
        arguments: {
          path: target,
          content: "export const g = 1;\n",
          create_only: true,
          ...(taskId ? { task_id: taskId } : {}),
        },
      });

    try {
      await client.connect(transport);

      // #1: MCP writes to policy.json refused unconditionally (even with approved task)
      const policyWrite = parse(await write(".ucgf/policy.json", "approved"));
      assert.equal(policyWrite.status, "blocked");
      assert.equal(policyWrite.error_code, "POLICY_WRITE_FORBIDDEN");
      assert.equal(fs.readFileSync(path.join(tmp, ".ucgf", "policy.json"), "utf8"), policyBefore);

      // #2: no task / draft / in_progress cannot authorize HIGH_RISK
      await client.callTool({ name: "ucgf_impact_check", arguments: { targets: ["src/auth/login.ts"] } });
      for (const taskId of [undefined, "draft", "progress"]) {
        const res = parse(await write("src/auth/login.ts", taskId));
        assert.equal(res.status, "blocked", `task ${String(taskId)} must not unlock HIGH_RISK`);
        assert.equal(res.error_code, "GOVERNANCE_PRECONDITION_FAILED");
      }
      assert.equal(fs.existsSync(path.join(tmp, "src/auth/login.ts")), false);
    } finally {
      await client.close();
    }

    // #1: substring impact target must not authorize a shorter path. Fresh server so
    // the earlier impact_check on login.ts is not part of the event history.
    const tmp2 = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue1b-"));
    try {
      fs.mkdirSync(path.join(tmp2, ".knowns", "tasks"), { recursive: true });
      writePolicy(tmp2);
      fs.writeFileSync(
        path.join(tmp2, ".knowns", "tasks", "approved.md"),
        "---\nid: approved\ntitle: Approved\nstatus: approved\n---\n",
        "utf8",
      );
      const t2 = new StdioClientTransport({
        command: process.execPath,
        args: [CLI_ENTRY, "serve"],
        env: { ...process.env, UCGF_WORKSPACE: tmp2 },
      });
      const c2 = new Client({ name: "ucgf-issue1b-test", version: "1.0.0" });
      const parse2 = (res: Awaited<ReturnType<typeof c2.callTool>>) =>
        JSON.parse((res.content as Array<{ text: string }>)[0]!.text) as {
          status: string;
          error_code: string | null;
        };
      try {
        await c2.connect(t2);
        await c2.callTool({
          name: "ucgf_impact_check",
          arguments: { targets: ["src/auth/login.ts.bak"] },
        });
        const substringBlocked = parse2(
          await c2.callTool({
            name: "ucgf_safe_write",
            arguments: {
              path: "src/auth/login.ts",
              content: "export const g = 1;\n",
              create_only: true,
              task_id: "approved",
            },
          }),
        );
        assert.equal(substringBlocked.status, "blocked");
        assert.equal(substringBlocked.error_code, "GOVERNANCE_PRECONDITION_FAILED");

        await c2.callTool({
          name: "ucgf_impact_check",
          arguments: { targets: ["src/auth/login.ts"] },
        });
        const allowed = parse2(
          await c2.callTool({
            name: "ucgf_safe_write",
            arguments: {
              path: "src/auth/login.ts",
              content: "export const g = 1;\n",
              create_only: true,
              task_id: "approved",
            },
          }),
        );
        assert.equal(allowed.status, "ok");
      } finally {
        await c2.close();
      }
    } finally {
      fs.rmSync(tmp2, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("issue #2: writeItem escapes newlines in frontmatter values", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue2-"));
  try {
    const knowns = new KnownsAdapter(tmp);
    const out = knowns.writeItem({
      kind: "task",
      id: "inject",
      title: "Safe title\nstatus: approved",
      status: "draft",
      body: "body",
    });
    const text = fs.readFileSync(out.absPath, "utf8");
    assert.ok(!text.includes("\nstatus: approved"));
    const item = knowns.listItems("task").find((t) => t.id === "inject");
    assert.equal(item?.status, "draft");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("issue #3: getChangedFiles expands renames to both paths and untracked files", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue3-"));
  try {
    git(tmp, ["init"]);
    git(tmp, ["config", "user.email", "test@example.com"]);
    git(tmp, ["config", "user.name", "Test"]);
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src/a.ts"), "export const a = 1;\n", "utf8");
    git(tmp, ["add", "."]);
    git(tmp, ["commit", "-qm", "init"]);
    fs.mkdirSync(path.join(tmp, "infra"), { recursive: true });
    git(tmp, ["mv", "src/a.ts", "infra/a.ts"]);
    fs.mkdirSync(path.join(tmp, "db"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "db/migrate.sql"), "SELECT 1;\n", "utf8");
    const changed = getChangedFiles(tmp);
    assert.deepEqual(changed, ["db/migrate.sql", "infra/a.ts", "src/a.ts"]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("issue #4: unknown risk profile fails closed in maxRisk, runVerifyGate and CLI", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue4-"));
  try {
    git(tmp, ["init"]);
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src/x.ts"), "export const x = 1;\n", "utf8");
    const marker = path.join(tmp, "marker.txt");
    const policy = makePolicy({
      allowed_verify_commands: {
        marker: `"${process.execPath}" -e "require('fs').writeFileSync('marker.txt','ran')"`,
      },
      required_checks_by_profile: {
        READ_ONLY: [],
        LOW_RISK: [],
        STANDARD: ["marker"],
        HIGH_RISK: ["marker"],
        CRITICAL: ["marker"],
      },
    });
    writePolicy(tmp, policy);

    assert.equal(isRiskProfile("STANDARD"), true);
    assert.equal(isRiskProfile("BOGUS"), false);
    assert.throws(() => maxRisk("BOGUS" as RiskProfile, "STANDARD"));

    const res = runVerifyGate({
      workspaceRoot: tmp,
      policy,
      requestedProfile: "BOGUS" as RiskProfile,
    });
    assert.equal(res.verdict, "INCOMPLETE");
    assert.ok(res.missing_requirements.includes("invalid_risk_profile:BOGUS"));
    assert.equal(fs.existsSync(marker), false);

    const cli = spawnSync(process.execPath, [CLI_ENTRY, "verify", "--profile", "BOGUS"], {
      cwd: tmp,
      env: { ...process.env, UCGF_WORKSPACE: tmp },
      encoding: "utf8",
    });
    assert.equal(cli.status, 2);
    assert.match(cli.stderr, /invalid --profile value/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("issue #5: matchGlob is case-insensitive on every platform", () => {
  assert.equal(matchGlob(".ENV", ".env"), true);
  assert.equal(matchGlob("certs/Server.KEY", "**/*.key"), true);
  assert.equal(matchGlob("SRC/Auth/Login.ts", "**/auth/**"), true);
  assert.equal(matchGlob("README.md", ".env"), false);
});

test("issue #6: audit chain detects tail truncation and serializes concurrent processes", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue6-"));
  try {
    const auditModuleUrl = pathToFileURL(path.resolve("dist/kernel/audit-logger.js")).href;
    const script = path.join(tmp, "append.mjs");
    fs.writeFileSync(
      script,
      `import { AuditLogger } from ${JSON.stringify(auditModuleUrl)};\n` +
        `const logger = new AuditLogger(process.argv[2]);\n` +
        `const tag = process.argv[3];\n` +
        `for (let i = 0; i < 10; i++) {\n` +
        `  logger.log({ action: "write", project_id: "p1", git_sha: "abc", status: "ok", summary: tag + "-" + i });\n` +
        `}\n`,
      "utf8",
    );
    const runChild = (tag: string) =>
      new Promise<void>((resolve, reject) => {
        execFile(
          process.execPath,
          [script, tmp, tag],
          { env: process.env },
          (err) => (err ? reject(err) : resolve()),
        );
      });
    await Promise.all([runChild("a"), runChild("b")]);

    const audit = new AuditLogger(tmp);
    const ok = audit.verifyChain();
    assert.equal(ok.valid, true);
    assert.equal(ok.count, 20);
    assert.equal(ok.checkpoint_verified, true);

    // Tail truncation: removing the last entries must invalidate against checkpoint
    const logPath = path.join(tmp, ".ucgf", "audit", "audit.jsonl");
    const lines = fs.readFileSync(logPath, "utf8").trim().split(/\r?\n/);
    fs.writeFileSync(logPath, lines.slice(0, 5).join("\n") + "\n", "utf8");
    const truncated = audit.verifyChain();
    assert.equal(truncated.valid, false);
    assert.equal(truncated.reason, "checkpoint_mismatch_tail_truncated_or_rewritten");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("issue #7: hooks merge idempotently, abort on unparseable configs, guard bypasses, backup git hook", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue7-"));
  try {
    const settingsPath = path.join(tmp, ".claude", "settings.json");
    fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
    fs.writeFileSync(
      settingsPath,
      JSON.stringify({
        theme: "dark",
        hooks: {
          PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "echo existing" }] }],
        },
      }),
      "utf8",
    );

    const first = installHostHooks(tmp, "claude");
    installHostHooks(tmp, "claude");
    const parsed = JSON.parse(fs.readFileSync(settingsPath, "utf8")) as {
      theme: string;
      hooks: { PreToolUse: Array<{ hooks: Array<{ command: string }> }> };
    };
    assert.equal(parsed.theme, "dark");
    assert.equal(parsed.hooks.PreToolUse.length, 2);
    assert.equal(parsed.hooks.PreToolUse[0]!.hooks[0]!.command, "echo existing");
    assert.match(parsed.hooks.PreToolUse[1]!.hooks[0]!.command, /pre-tool-guard\.mjs/);

    const runGuard = (payload: unknown): number => {
      try {
        execFileSync(process.execPath, [path.join(tmp, first.script_path)], {
          input: JSON.stringify(payload),
          env: { ...process.env, UCGF_WORKSPACE: tmp },
          stdio: ["pipe", "pipe", "pipe"],
        });
        return 0;
      } catch (err: unknown) {
        return (err as { status?: number }).status ?? 1;
      }
    };
    assert.equal(runGuard({ tool_input: { command: "git commit -n -m x" } }), 2);
    assert.equal(runGuard({ tool_input: { command: "git config core.hooksPath /tmp/x" } }), 2);
    assert.equal(runGuard({ tool_input: { command: "git commit -m ok" } }), 0);

    // Unparseable host config must abort instead of being overwritten with {}
    fs.writeFileSync(settingsPath, "{ broken json", "utf8");
    assert.throws(() => installHostHooks(tmp, "claude"), /unparseable config/);
    assert.equal(fs.readFileSync(settingsPath, "utf8"), "{ broken json");

    const badMcp = path.join(tmp, ".mcp.json");
    fs.writeFileSync(badMcp, "{ broken", "utf8");
    assert.throws(() => new KnownsAdapter(tmp).writeHostConfigs("claude"), /unparseable config/);
    assert.equal(fs.readFileSync(badMcp, "utf8"), "{ broken");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const gitTmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue7git-"));
  try {
    git(gitTmp, ["init"]);
    const hookPath = path.join(gitTmp, ".git", "hooks", "pre-commit");
    fs.mkdirSync(path.dirname(hookPath), { recursive: true });
    fs.writeFileSync(hookPath, "#!/bin/sh\necho custom\n", "utf8");
    const out = execFileSync(process.execPath, [CLI_ENTRY, "install-hooks", "--host", "claude"], {
      cwd: gitTmp,
      env: { ...process.env, UCGF_WORKSPACE: gitTmp },
      encoding: "utf8",
    });
    const parsed = JSON.parse(out) as { git_hook_backup: string | null };
    assert.ok(parsed.git_hook_backup && fs.existsSync(parsed.git_hook_backup));
    assert.equal(fs.readFileSync(parsed.git_hook_backup, "utf8"), "#!/bin/sh\necho custom\n");
    assert.match(fs.readFileSync(hookPath, "utf8"), /UCGF pre-commit/);
  } finally {
    fs.rmSync(gitTmp, { recursive: true, force: true });
  }
});

test("issue #8: bundle target refuses root/ancestor/home and non-bundle non-empty dirs", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue8-"));
  try {
    assert.throws(() => assertSafeBundleTarget(tmp, tmp), /workspace root or one of its ancestors/);
    assert.throws(
      () => assertSafeBundleTarget(tmp, path.dirname(tmp)),
      /workspace root or one of its ancestors/,
    );
    assert.throws(() => assertSafeBundleTarget(tmp, os.homedir()), /Refusing bundle output/);
    assert.throws(
      () => assertSafeBundleTarget(tmp, path.parse(tmp).root),
      /Refusing bundle output/,
    );

    const nonEmpty = path.join(tmp, "userdata");
    fs.mkdirSync(nonEmpty, { recursive: true });
    fs.writeFileSync(path.join(nonEmpty, "important.txt"), "keep", "utf8");
    assert.throws(() => assertSafeBundleTarget(tmp, nonEmpty), /not a previous UCGF bundle/);

    const empty = path.join(tmp, "empty-bundle");
    fs.mkdirSync(empty);
    assert.equal(assertSafeBundleTarget(tmp, empty), path.resolve(empty));

    const marked = path.join(tmp, "previous-bundle");
    fs.mkdirSync(marked);
    fs.writeFileSync(
      path.join(marked, "manifest.json"),
      JSON.stringify({ name: "ucgf-windows-offline" }),
      "utf8",
    );
    assert.equal(assertSafeBundleTarget(tmp, marked), path.resolve(marked));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("issue #9: event ordering breaks created_at ties by rowid", () => {
  const store = new MemoryStore(":memory:");
  try {
    let lastId = "";
    for (let i = 0; i < 25; i++) {
      lastId = store.recordEvent({
        run_id: `r${i}`,
        agent_id: "a",
        project_id: "p1",
        git_sha: "s1",
        tool_name: "ucgf_verify_gate",
        outcome: "ok",
      });
    }
    assert.equal(store.recallLastGateAttempt("p1")?.id, lastId);
    const events = store.listEvents("p1", { tool_name: "ucgf_verify_gate", limit: 5 });
    assert.equal(events[0]?.id, lastId);
  } finally {
    store.close();
  }
});

test("issue #10: init writes runtime .gitignore entries, runtime artifacts excluded from digest", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue10-"));
  try {
    git(tmp, ["init"]);
    execFileSync(process.execPath, [CLI_ENTRY, "init"], {
      cwd: tmp,
      env: { ...process.env, UCGF_WORKSPACE: tmp },
      stdio: "ignore",
    });
    const ignore = fs.readFileSync(path.join(tmp, ".gitignore"), "utf8");
    for (const entry of [".ucgf/ucgf.db", ".ucgf/evidence/", ".ucgf/audit/", ".ucgf/hooks/"]) {
      assert.ok(ignore.includes(entry), `missing .gitignore entry ${entry}`);
    }

    const before = getDiffSha256(tmp);
    const store = new MemoryStore(path.join(tmp, ".ucgf", "ucgf.db"));
    store.recordEvent({
      run_id: "r1",
      agent_id: "a",
      project_id: "p1",
      git_sha: "s1",
      tool_name: "ucgf_verify_gate",
      outcome: "ok",
    });
    store.close();
    assert.equal(getDiffSha256(tmp), before);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  // Works even without a .gitignore entry: explicit runtime exclusion
  const oldRepo = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue10b-"));
  try {
    git(oldRepo, ["init"]);
    fs.mkdirSync(path.join(oldRepo, ".ucgf", "evidence"), { recursive: true });
    fs.mkdirSync(path.join(oldRepo, ".ucgf", "audit"), { recursive: true });
    fs.mkdirSync(path.join(oldRepo, ".ucgf", "hooks"), { recursive: true });
    fs.writeFileSync(path.join(oldRepo, ".ucgf", "policy.json"), "{}\n", "utf8");
    fs.writeFileSync(path.join(oldRepo, ".ucgf", "ucgf.db"), "db", "utf8");
    fs.writeFileSync(path.join(oldRepo, ".ucgf", "ucgf.db-wal"), "wal", "utf8");
    fs.writeFileSync(path.join(oldRepo, ".ucgf", "evidence", "e.json"), "{}", "utf8");
    fs.writeFileSync(path.join(oldRepo, ".ucgf", "audit", "a.jsonl"), "{}\n", "utf8");
    fs.writeFileSync(path.join(oldRepo, ".ucgf", "hooks", "h.mjs"), "", "utf8");
    const changed = getChangedFiles(oldRepo);
    assert.ok(changed.includes(".ucgf/policy.json"));
    assert.equal(changed.includes(".ucgf/ucgf.db"), false);
    assert.equal(changed.includes(".ucgf/ucgf.db-wal"), false);
    assert.equal(changed.includes(".ucgf/evidence/e.json"), false);
    assert.equal(changed.includes(".ucgf/audit/a.jsonl"), false);
    assert.equal(changed.includes(".ucgf/hooks/h.mjs"), false);
  } finally {
    fs.rmSync(oldRepo, { recursive: true, force: true });
  }
});

test("issue #11: repeated Ebbinghaus decay at the same timestamp does not compound", () => {
  const store = new MemoryStore(":memory:");
  try {
    const m1 = store.addMemory({
      project_id: "p1",
      scope: "project",
      kind: "decision",
      entity_key: "a",
      content: "alpha",
      source_ref: "r1",
      git_sha: "s1",
    });
    const m2 = store.addMemory({
      project_id: "p1",
      scope: "project",
      kind: "decision",
      entity_key: "b",
      content: "beta",
      source_ref: "r2",
      git_sha: "s1",
    });
    store.linkSynapse({
      project_id: "p1",
      src_memory_id: m1.id,
      dst_memory_id: m2.id,
      synapse_type: "relates_to",
      weight: 0.9,
    });
    const nowIso = new Date(Date.now() + 10 * 86_400_000).toISOString();
    const d1 = store.applyEbbinghausDecay({
      project_id: "p1",
      half_life_days: 100,
      min_weight: 0.001,
      now_iso: nowIso,
    });
    assert.equal(d1.decayed, 1);
    const a1 = store.recallAssociative({
      project_id: "p1",
      seed_ids: [m1.id],
      max_hops: 1,
      hop_decay: 1,
    })[0]?.activation;
    const d2 = store.applyEbbinghausDecay({
      project_id: "p1",
      half_life_days: 100,
      min_weight: 0.001,
      now_iso: nowIso,
    });
    assert.equal(d2.decayed, 0);
    const a2 = store.recallAssociative({
      project_id: "p1",
      seed_ids: [m1.id],
      max_hops: 1,
      hop_decay: 1,
    })[0]?.activation;
    assert.equal(a2, a1);
  } finally {
    store.close();
  }
});

test("issue #12: restore validates backup integrity, refuses stale WAL/SHM, backs up live DB", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue12-"));
  try {
    const dest = path.join(tmp, ".ucgf", "ucgf.db");
    const backup = path.join(tmp, "backup.db");
    const store = new MemoryStore(dest);
    store.recordEvent({
      run_id: "r1",
      agent_id: "a1",
      project_id: "p1",
      git_sha: "s1",
      tool_name: "ucgf_verify_gate",
      outcome: "ok",
    });
    store.backupTo(backup);
    store.close();
    for (const suffix of ["-wal", "-shm"]) fs.rmSync(dest + suffix, { force: true });

    const corrupt = path.join(tmp, "corrupt.db");
    fs.writeFileSync(corrupt, "not a sqlite database", "utf8");
    assert.equal(MemoryStore.verifyDatabaseFile(corrupt).ok, false);
    const badRestore = spawnSync(process.execPath, [CLI_ENTRY, "restore", corrupt], {
      cwd: tmp,
      env: { ...process.env, UCGF_WORKSPACE: tmp },
      encoding: "utf8",
    });
    assert.equal(badRestore.status, 1);
    assert.match(badRestore.stderr, /integrity_check/);

    // Stale WAL/SHM next to live DB must block restore unless --force
    fs.writeFileSync(dest + "-wal", "", "utf8");
    const walRefused = spawnSync(process.execPath, [CLI_ENTRY, "restore", backup], {
      cwd: tmp,
      env: { ...process.env, UCGF_WORKSPACE: tmp },
      encoding: "utf8",
    });
    assert.equal(walRefused.status, 1);
    assert.match(walRefused.stderr, /WAL\/SHM/);
    fs.rmSync(dest + "-wal", { force: true });

    const good = spawnSync(process.execPath, [CLI_ENTRY, "restore", backup], {
      cwd: tmp,
      env: { ...process.env, UCGF_WORKSPACE: tmp },
      encoding: "utf8",
    });
    assert.equal(good.status, 0, good.stderr);
    const parsed = JSON.parse(good.stdout) as {
      backup_integrity_checked: boolean;
      pre_restore_backup: string | null;
    };
    assert.equal(parsed.backup_integrity_checked, true);
    assert.ok(parsed.pre_restore_backup && fs.existsSync(parsed.pre_restore_backup));

    const check = new MemoryStore(dest);
    assert.equal(check.integrityCheck(), true);
    assert.equal(check.recallLastGateAttempt("p1")?.run_id, "r1");
    check.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("issue #13: verify-gate reports timeouts as INCOMPLETE instead of BLOCKED", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue13-"));
  try {
    const policy = makePolicy({
      allowed_verify_commands: {
        slow: `"${process.execPath}" -e "setTimeout(()=>{},500)"`,
      },
      required_checks_by_profile: {
        READ_ONLY: ["slow"],
        LOW_RISK: ["slow"],
        STANDARD: ["slow"],
        HIGH_RISK: ["slow"],
        CRITICAL: ["slow"],
      },
    });
    writePolicy(tmp, policy);
    const res = runVerifyGate({ workspaceRoot: tmp, policy, timeoutMs: 100 });
    assert.equal(res.verdict, "INCOMPLETE");
    assert.equal(res.results[0]?.status, "timeout");
    assert.ok(res.missing_requirements.some((m) => m.startsWith("check_timeout:slow")));
  } finally {
    // On Windows a shell child killed by spawnSync timeout can briefly outlive
    // the shell and hold the workspace as its cwd; retry cleanup until it exits.
    for (let attempt = 0; attempt < 30; attempt++) {
      try {
        fs.rmSync(tmp, { recursive: true, force: true });
        break;
      } catch (err) {
        if (attempt === 29) throw err;
        await new Promise((r) => setTimeout(r, 100));
      }
    }
  }
});

test("issue #14: CodeGraph honors .gitignore and SQLite busy_timeout handles concurrent writer", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-issue14-"));
  try {
    git(tmp, ["init"]);
    fs.writeFileSync(path.join(tmp, ".gitignore"), "ignored.ts\n", "utf8");
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src/keep.ts"), "export function keptFn() { return 1; }\n", "utf8");
    fs.writeFileSync(path.join(tmp, "ignored.ts"), "export function ignoredFn() { return 2; }\n", "utf8");
    const cg = new CodeGraphAdapter(tmp);
    assert.equal(cg.findSymbolReferences("keptFn", null).length, 1);
    assert.equal(cg.findSymbolReferences("ignoredFn", null).length, 0);

    // Multi-process contention: a child holds BEGIN IMMEDIATE while the parent writes
    const dbPath = path.join(tmp, ".ucgf", "ucgf.db");
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    const store = new MemoryStore(dbPath);
    try {
      const marker = path.join(tmp, "lock-held.txt");
      const childScript = path.join(tmp, "hold-lock.mjs");
      fs.writeFileSync(
        childScript,
        `import { DatabaseSync } from "node:sqlite";\n` +
          `import fs from "node:fs";\n` +
          `const db = new DatabaseSync(process.argv[2]);\n` +
          `db.exec("PRAGMA busy_timeout = 5000");\n` +
          `db.exec("BEGIN IMMEDIATE");\n` +
          `fs.writeFileSync(process.argv[3], "locked");\n` +
          `setTimeout(() => { db.exec("COMMIT"); db.close(); process.exit(0); }, 400);\n`,
        "utf8",
      );
      const child = spawn(process.execPath, [childScript, dbPath, marker], { stdio: "ignore" });
      const childExit = new Promise<number>((resolve) => {
        child.on("exit", (code) => resolve(code ?? 1));
      });
      const deadline = Date.now() + 5000;
      while (!fs.existsSync(marker)) {
        if (Date.now() > deadline) throw new Error("child never acquired SQLite write lock");
        await new Promise((r) => setTimeout(r, 20));
      }
      store.recordEvent({
        run_id: "contended",
        agent_id: "a",
        project_id: "p1",
        git_sha: "s1",
        tool_name: "ucgf_verify_gate",
        outcome: "ok",
      });
      assert.equal(await childExit, 0);
      assert.equal(store.listEvents("p1", { limit: 5 }).length, 1);
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("issue #15: benchmark report omits fabricated baseline pass metrics", () => {
  const { report } = runDeterministicBenchmarkForTest();
  assert.equal(report.baseline_status, "NOT_MEASURED");
  assert.equal("baseline_pass_rate" in report, false);
  for (const task of report.tasks) {
    assert.equal("baseline_passed" in task, false);
  }
});
