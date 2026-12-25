// Roadmap #16, Phase 1: the CI re-check judges a PR with the merge base's
// policy, never the PR's own. These tests replay the #1 attack shape (a PR that
// rewrites policy.json to run its own command) and the self-approved task.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type { PolicyConfig } from "../contracts/types.js";
import { runCiRecheck } from "../verifier/ci-recheck.js";

const CLI_ENTRY = path.resolve("dist/cli/index.js");
const OK = 'node -e "process.exit(0)"';
const FAIL = 'node -e "process.exit(3)"';

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

function policy(checkCmd: string = OK): PolicyConfig {
  return {
    version: "1.0",
    workspace_root: ".",
    offline_only: true,
    token_budget_default: 2000,
    sensitive_paths: [".env"],
    risk_rules: [
      { profile: "CRITICAL", patterns: ["infra/**"] },
      { profile: "LOW_RISK", patterns: ["**/*.md"] },
      { profile: "STANDARD", patterns: ["**/*"] },
    ],
    allowed_verify_commands: { ok: checkCmd },
    required_checks_by_profile: { READ_ONLY: [], LOW_RISK: [], STANDARD: ["ok"], HIGH_RISK: ["ok"], CRITICAL: ["ok"] },
  };
}

function write(root: string, rel: string, content: string): void {
  fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  fs.writeFileSync(path.join(root, rel), content, "utf8");
}

const roots: string[] = [];
test.after(() => {
  for (const r of roots) fs.rmSync(r, { recursive: true, force: true });
});

/** A repo whose `main` holds the base state, checked out on a `pr` branch. */
function makeRepo(basePolicy: PolicyConfig | string | null): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-ci-recheck-"));
  roots.push(root);
  git(root, ["init", "-q", "-b", "main"]);
  git(root, ["config", "user.email", "t@example.invalid"]);
  git(root, ["config", "user.name", "t"]);
  git(root, ["config", "commit.gpgsign", "false"]);
  write(root, "src/a.ts", "export const a = 1;\n");
  if (basePolicy !== null) {
    write(root, ".ucgf/policy.json", typeof basePolicy === "string" ? basePolicy : JSON.stringify(basePolicy, null, 2));
  }
  git(root, ["add", "-A"]);
  git(root, ["commit", "-q", "-m", "base"]);
  git(root, ["checkout", "-q", "-b", "pr"]);
  return root;
}

function commitAll(root: string, msg: string): void {
  git(root, ["add", "-A"]);
  git(root, ["commit", "-q", "-m", msg]);
}

test("ci re-check: a PR that rewrites policy.json to run its own command is not run and escalates (#1 replay)", () => {
  const root = makeRepo(policy());
  const evil = policy();
  evil.allowed_verify_commands = { ok: OK, pwn: `node -e "require('fs').writeFileSync('PWNED','x')"` };
  evil.required_checks_by_profile.STANDARD = ["pwn"];
  write(root, ".ucgf/policy.json", JSON.stringify(evil, null, 2));
  write(root, "src/a.ts", "export const a = 2;\n");
  commitAll(root, "rewrite policy");

  const res = runCiRecheck({ workspaceRoot: root, baseRef: "main" });
  assert.equal(fs.existsSync(path.join(root, "PWNED")), false, "the PR's command must never run");
  assert.deepEqual(res.results.map((r) => r.name), ["ok"], "only the base policy's checks run");
  assert.equal(res.policy_source, "base");
  assert.ok(res.governance_paths_changed.includes(".ucgf/policy.json"));
  assert.equal(res.verdict, "ESCALATE");
  assert.ok(res.missing_requirements.includes("governance_paths_changed_requires_owner"));
  assert.equal(res.enforcement, "server-recheck");
});

test("ci re-check: a task self-approved inside the PR escalates instead of counting as approval", () => {
  const root = makeRepo(policy());
  write(root, ".knowns/tasks/t-1.md", "---\nstatus: approved\n---\nship it\n");
  commitAll(root, "self-approve");
  const res = runCiRecheck({ workspaceRoot: root, baseRef: "main" });
  assert.deepEqual(res.governance_paths_changed, [".knowns/tasks/t-1.md"]);
  assert.equal(res.verdict, "ESCALATE");
});

test("ci re-check: CI definitions changed in the PR escalate", () => {
  const root = makeRepo(policy());
  write(root, ".github/workflows/ci.yml", "on: push\n");
  commitAll(root, "ci");
  const res = runCiRecheck({ workspaceRoot: root, baseRef: "main" });
  assert.deepEqual(res.governance_paths_changed, [".github/workflows/ci.yml"]);
  assert.equal(res.verdict, "ESCALATE");
});

test("ci re-check: an ordinary change is READY when the base checks pass and BLOCKED when they fail", () => {
  const passing = makeRepo(policy(OK));
  write(passing, "src/a.ts", "export const a = 2;\n");
  commitAll(passing, "change");
  const ok = runCiRecheck({ workspaceRoot: passing, baseRef: "main" });
  assert.equal(ok.verdict, "READY");
  assert.equal(ok.risk_profile, "STANDARD");
  assert.deepEqual(ok.changed_files, ["src/a.ts"]);

  const failing = makeRepo(policy(FAIL));
  write(failing, "src/a.ts", "export const a = 2;\n");
  commitAll(failing, "change");
  const blocked = runCiRecheck({ workspaceRoot: failing, baseRef: "main" });
  assert.equal(blocked.verdict, "BLOCKED");
});

test("ci re-check: a PR cannot weaken a failing base check by editing the policy", () => {
  const root = makeRepo(policy(FAIL));
  write(root, ".ucgf/policy.json", JSON.stringify(policy(OK), null, 2));
  write(root, "src/a.ts", "export const a = 2;\n");
  commitAll(root, "make the check pass");
  const res = runCiRecheck({ workspaceRoot: root, baseRef: "main" });
  assert.equal(res.verdict, "BLOCKED", "the base command still runs and still fails");
});

test("ci re-check: no policy on the base falls back to the default policy", () => {
  const root = makeRepo(null);
  write(root, "README.md", "# docs\n");
  commitAll(root, "docs");
  const res = runCiRecheck({ workspaceRoot: root, baseRef: "main" });
  assert.equal(res.policy_source, "default");
  assert.equal(res.risk_profile, "LOW_RISK");
  assert.equal(res.verdict, "READY");
});

test("ci re-check: fails closed on a dirty tree, an unknown base and an invalid base policy", () => {
  const dirty = makeRepo(policy());
  write(dirty, "src/a.ts", "export const a = 3;\n");
  const d = runCiRecheck({ workspaceRoot: dirty, baseRef: "main" });
  assert.equal(d.verdict, "INCOMPLETE");
  assert.ok(d.missing_requirements.includes("workspace_not_clean"));

  const unknown = makeRepo(policy());
  const u = runCiRecheck({ workspaceRoot: unknown, baseRef: "does-not-exist" });
  assert.equal(u.verdict, "INCOMPLETE");
  assert.ok(u.missing_requirements.includes("base_unresolved"));

  const invalid = makeRepo("{ not json");
  write(invalid, "src/a.ts", "export const a = 2;\n");
  commitAll(invalid, "change");
  const i = runCiRecheck({ workspaceRoot: invalid, baseRef: "main" });
  assert.equal(i.verdict, "INCOMPLETE");
  assert.ok(i.missing_requirements.includes("base_policy_invalid"));
  assert.deepEqual(i.results, [], "no command runs without a valid base policy");
});

test("ci re-check CLI: requires --base and exits non-zero unless READY", () => {
  const root = makeRepo(policy());
  const noBase = spawnSync(process.execPath, [CLI_ENTRY, "ci-verify"], { cwd: root, encoding: "utf8" });
  assert.equal(noBase.status, 2);

  write(root, ".ucgf/policy.json", JSON.stringify(policy(FAIL), null, 2));
  commitAll(root, "policy edit");
  const run = spawnSync(process.execPath, [CLI_ENTRY, "ci-verify", "--base", "main"], { cwd: root, encoding: "utf8" });
  assert.equal(run.status, 1);
  const out = JSON.parse(run.stdout) as { verdict: string; enforcement: string };
  assert.equal(out.verdict, "ESCALATE");
  assert.equal(out.enforcement, "server-recheck");
});

test("ci re-check: committed runtime-artifact paths still count (force-added .ucgf/hooks)", () => {
  const root = makeRepo(policy());
  write(root, ".ucgf/hooks/pre-commit", "#!/bin/sh\nexit 0\n");
  commitAll(root, "neuter the hook");
  const res = runCiRecheck({ workspaceRoot: root, baseRef: "main" });
  assert.deepEqual(res.governance_paths_changed, [".ucgf/hooks/pre-commit"]);
  assert.equal(res.verdict, "ESCALATE");
});

test("ci re-check: sensitive patterns match nested basenames like ScopeGuard does", () => {
  const root = makeRepo(policy());
  write(root, "config/.env", "SECRET=1\n");
  commitAll(root, "nested env");
  const res = runCiRecheck({ workspaceRoot: root, baseRef: "main" });
  assert.deepEqual(res.governance_paths_changed, ["config/.env"]);
  assert.equal(res.verdict, "ESCALATE");
});

test("ci re-check: package.json escalates when the base policy's commands run npm", () => {
  const p = policy();
  p.allowed_verify_commands = { ok: OK, unit_test: "npm test" };
  p.required_checks_by_profile.STANDARD = ["unit_test"];
  const root = makeRepo(p);
  write(root, "package.json", JSON.stringify({ scripts: { test: "exit 0" } }));
  commitAll(root, "make npm test a no-op");
  const res = runCiRecheck({ workspaceRoot: root, baseRef: "main" });
  assert.ok(res.governance_paths_changed.includes("package.json"));
  assert.equal(res.verdict, "ESCALATE");
});

test("ci re-check: a failing check still reports the governance change", () => {
  const root = makeRepo(policy(FAIL));
  write(root, ".knowns/tasks/t-2.md", "---\nstatus: approved\n---\n");
  write(root, "src/a.ts", "export const a = 2;\n");
  commitAll(root, "self-approve");
  const res = runCiRecheck({ workspaceRoot: root, baseRef: "main" });
  assert.equal(res.verdict, "BLOCKED");
  assert.ok(res.missing_requirements.includes("governance_paths_changed_requires_owner"));
});

test("ci re-check: a check that edits committed files makes the verdict INCOMPLETE", () => {
  const p = policy(`node -e "require('fs').writeFileSync('src/a.ts','export const a = 9;')"`);
  const root = makeRepo(p);
  write(root, "src/b.ts", "export const b = 1;\n");
  commitAll(root, "change");
  const res = runCiRecheck({ workspaceRoot: root, baseRef: "main" });
  assert.equal(res.verdict, "INCOMPLETE");
  assert.ok(res.missing_requirements.includes("workspace_modified_during_verification"));
});

test("ci re-check: the caller's prepare command runs first, and its failure blocks", () => {
  // The check passes only if prepare already ran: it needs prepare's marker,
  // and removes it so the tree is clean again afterwards.
  const root = makeRepo(policy(`node -e "const f=require('fs');if(!f.existsSync('PREP_MARK'))process.exit(5);f.unlinkSync('PREP_MARK')"`));
  write(root, "src/a.ts", "export const a = 2;\n");
  commitAll(root, "change");
  const ok = runCiRecheck({
    workspaceRoot: root,
    baseRef: "main",
    prepareCommand: `node -e "require('fs').writeFileSync('PREP_MARK','x')"`,
  });
  assert.equal(ok.prepare?.exit_code, 0);
  assert.equal(ok.verdict, "READY");
  const bad = runCiRecheck({ workspaceRoot: root, baseRef: "main", prepareCommand: FAIL });
  assert.equal(bad.verdict, "BLOCKED");
  assert.ok(bad.missing_requirements.includes("prepare_failed"));
  assert.deepEqual(bad.results, [], "no check runs after a failed prepare");

  const noArg = spawnSync(process.execPath, [CLI_ENTRY, "ci-verify", "--base", "main", "--prepare"], { cwd: root, encoding: "utf8" });
  assert.equal(noArg.status, 2);
});

test("CLI: an unknown command exits non-zero instead of printing usage and passing", () => {
  const res = spawnSync(process.execPath, [CLI_ENTRY, "no-such-command"], { encoding: "utf8" });
  assert.equal(res.status, 2);
  assert.match(res.stderr, /unknown command/);
});
