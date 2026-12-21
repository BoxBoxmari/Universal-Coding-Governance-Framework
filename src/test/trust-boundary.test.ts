// Phase 0 close-out (roadmap #16): HIGH_RISK/CRITICAL local results are
// labelled advisory-local, and the host guard keeps blocking literal writes to
// CI workflow files. The guard cannot see paths computed at runtime; real
// protection for .github/** is server-side (Phase 1), documented in README.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { PolicyConfig } from "../contracts/types.js";
import { installHostHooks } from "../kernel/host-hooks.js";
import { localEnforcementFor } from "../kernel/trust-boundary.js";
import { runVerifyGate } from "../verifier/verify-gate.js";

const CLI_ENTRY = path.resolve("dist/cli/index.js");

function makePolicy(): PolicyConfig {
  return {
    version: "1.0",
    workspace_root: ".",
    offline_only: true,
    token_budget_default: 2000,
    sensitive_paths: [".env"],
    risk_rules: [
      { profile: "CRITICAL", patterns: ["infra/**"] },
      { profile: "HIGH_RISK", patterns: ["**/auth/**"] },
      { profile: "STANDARD", patterns: ["**/*"] },
    ],
    allowed_verify_commands: {},
    required_checks_by_profile: { READ_ONLY: [], LOW_RISK: [], STANDARD: [], HIGH_RISK: [], CRITICAL: [] },
  };
}

function writePolicy(root: string, policy: PolicyConfig = makePolicy()): void {
  fs.mkdirSync(path.join(root, ".ucgf"), { recursive: true });
  fs.writeFileSync(path.join(root, ".ucgf", "policy.json"), JSON.stringify(policy, null, 2) + "\n", "utf8");
}

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

test("trust boundary: localEnforcementFor follows the profile-tiered threat model", () => {
  assert.equal(localEnforcementFor("READ_ONLY"), "local");
  assert.equal(localEnforcementFor("LOW_RISK"), "local");
  assert.equal(localEnforcementFor("STANDARD"), "local");
  assert.equal(localEnforcementFor("HIGH_RISK"), "advisory-local");
  assert.equal(localEnforcementFor("CRITICAL"), "advisory-local");
});

test("trust boundary: verify gate labels HIGH_RISK/CRITICAL verdicts advisory-local, in result and evidence", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-trust-verify-"));
  try {
    git(tmp, ["init"]);
    const policy = makePolicy();
    writePolicy(tmp, policy);
    for (const [profile, expected] of [
      ["STANDARD", "local"],
      ["HIGH_RISK", "advisory-local"],
      ["CRITICAL", "advisory-local"],
    ] as const) {
      const res = runVerifyGate({ workspaceRoot: tmp, policy, requestedProfile: profile });
      assert.equal(res.risk_profile, profile);
      assert.equal(res.enforcement, expected, `${profile} verdict label`);
      const evidence = JSON.parse(fs.readFileSync(path.join(tmp, res.evidence_path), "utf8")) as {
        enforcement: string;
      };
      assert.equal(evidence.enforcement, expected, `${profile} evidence label`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("trust boundary: ucgf_safe_write labels a HIGH_RISK write advisory-local and a STANDARD write local", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-trust-write-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [CLI_ENTRY, "serve"],
    env: { ...process.env, UCGF_WORKSPACE: tmp },
  });
  const client = new Client({ name: "ucgf-trust-write-test", version: "1.0.0" });
  const parse = (res: Awaited<ReturnType<typeof client.callTool>>) =>
    JSON.parse((res.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      data: { risk_profile?: string; enforcement?: string };
    };
  try {
    writePolicy(tmp);
    fs.mkdirSync(path.join(tmp, ".knowns", "tasks"), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, ".knowns", "tasks", "approved.md"),
      "---\nid: approved\ntitle: Approved\nstatus: approved\n---\n",
      "utf8",
    );
    await client.connect(transport);
    await client.callTool({ name: "ucgf_impact_check", arguments: { targets: ["src/auth/login.ts"] } });
    const high = parse(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: { path: "src/auth/login.ts", content: "export const a = 1;\n", create_only: true, task_id: "approved" },
      }),
    );
    assert.equal(high.status, "ok");
    assert.equal(high.data.risk_profile, "HIGH_RISK");
    assert.equal(high.data.enforcement, "advisory-local");

    const std = parse(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: { path: "src/util.ts", content: "export const b = 2;\n", create_only: true },
      }),
    );
    assert.equal(std.status, "ok");
    assert.equal(std.data.risk_profile, "STANDARD");
    assert.equal(std.data.enforcement, "local");
  } finally {
    await client.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("trust boundary: ucgf doctor lists advisory-local profiles and warns", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-trust-doctor-"));
  try {
    git(tmp, ["init"]);
    writePolicy(tmp);
    const out = spawnSync(process.execPath, [CLI_ENTRY, "doctor"], {
      cwd: tmp,
      env: { ...process.env, UCGF_WORKSPACE: tmp },
      encoding: "utf8",
    });
    const report = JSON.parse(out.stdout) as {
      trust_boundary: { advisory_local_profiles: string[] };
      warnings: string[];
    };
    assert.deepEqual([...report.trust_boundary.advisory_local_profiles].sort(), ["CRITICAL", "HIGH_RISK"]);
    assert.ok(report.warnings.some((w) => w.includes("advisory-local")));

    // A policy with no HIGH_RISK/CRITICAL rules has nothing to warn about.
    const plain = makePolicy();
    plain.risk_rules = [{ profile: "STANDARD", patterns: ["**/*"] }];
    writePolicy(tmp, plain);
    const out2 = spawnSync(process.execPath, [CLI_ENTRY, "doctor"], {
      cwd: tmp,
      env: { ...process.env, UCGF_WORKSPACE: tmp },
      encoding: "utf8",
    });
    const report2 = JSON.parse(out2.stdout) as typeof report;
    assert.deepEqual(report2.trust_boundary.advisory_local_profiles, []);
    assert.ok(!report2.warnings.some((w) => w.includes("advisory-local")));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("host guard: literal writes to .github/workflows are blocked through tools and shell", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-trust-guard-"));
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
    const blocked: unknown[] = [
      { tool_name: "Write", tool_input: { file_path: ".github/workflows/ci.yml", content: "x" } },
      { tool_name: "Edit", tool_input: { file_path: "./.GitHub/Workflows/ci.yml" } },
      { tool_name: "Write", tool_input: { file_path: "src/../.github/workflows/ci.yml" } },
      { tool_name: "Bash", tool_input: { command: "echo x > .github/workflows/ci.yml" } },
      { tool_name: "Bash", tool_input: { command: "cp evil.yml .github/workflows/" } },
      { tool_name: "Bash", tool_input: { command: "mkdir -p .github/workflows && touch .github/workflows/a.yml" } },
      { tool_name: "Bash", tool_input: { command: "sed -i s/x/y/ '.git''hub/workflows/ci.yml'" } },
      { tool_name: "Bash", tool_input: { command: "rm -rf .github" } },
      { tool_name: "PowerShell", tool_input: { command: "Set-Content .github\\workflows\\ci.yml x" } },
    ];
    for (const payload of blocked) {
      assert.equal(run(payload), 2, `expected block: ${JSON.stringify(payload)}`);
    }
    // Ordinary work outside protected paths is not blocked.
    assert.equal(run({ tool_name: "Write", tool_input: { file_path: "docs/github-workflows.md" } }), 0);
    assert.equal(run({ tool_name: "Bash", tool_input: { command: "npm test" } }), 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
