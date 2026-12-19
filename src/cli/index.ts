#!/usr/bin/env node
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { getGitSha, getProjectId } from "../adapters/git-utils.js";
import { KnownsAdapter } from "../adapters/knowns-adapter.js";
import { AuditLogger } from "../kernel/audit-logger.js";
import { loadPolicy } from "../kernel/policy-loader.js";
import { MemoryStore } from "../memory/memory-store.js";
import { runVerifyGate } from "../verifier/verify-gate.js";
import type { RiskProfile } from "../contracts/types.js";

const root = path.resolve(process.env.UCGF_WORKSPACE ?? process.cwd());
const args = process.argv.slice(2);
const cmd = args[0] ?? "doctor";

function printJson(obj: unknown) {
  console.log(JSON.stringify(obj, null, 2));
}

function ensureInit() {
  const ucgfDir = path.join(root, ".ucgf");
  fs.mkdirSync(ucgfDir, { recursive: true });
  const policyPath = path.join(ucgfDir, "policy.json");
  if (!fs.existsSync(policyPath)) {
    fs.writeFileSync(
      policyPath,
      JSON.stringify(
        {
          version: "1.0",
          workspace_root: ".",
          offline_only: true,
          token_budget_default: 2000,
          sensitive_paths: [".env", ".env.*", "*.pem", "*.key", "*.p12", ".git/**", "**/.ssh/**"],
          risk_rules: [
            { profile: "CRITICAL", patterns: ["infra/**", "deploy/**", "security/**", "**/*.sql"] },
            { profile: "HIGH_RISK", patterns: ["**/auth/**", "**/payment/**", "**/crypto/**", "package.json", "tsconfig.json", ".ucgf/**"] },
            { profile: "LOW_RISK", patterns: ["**/*.md", "docs/**"] },
            { profile: "STANDARD", patterns: ["**/*"] },
          ],
          allowed_verify_commands: {
            typecheck: "npm run typecheck",
            build: "npm run build",
            unit_test: "npm test",
            offline_test: "npm run test:offline",
          },
          required_checks_by_profile: {
            READ_ONLY: [],
            LOW_RISK: [],
            STANDARD: ["typecheck", "unit_test"],
            HIGH_RISK: ["typecheck", "build", "unit_test"],
            CRITICAL: ["typecheck", "build", "unit_test", "offline_test"],
          },
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );
  }
  const db = new MemoryStore(path.join(ucgfDir, "ucgf.db"));
  db.close();
}

switch (cmd) {
  case "init": {
    ensureInit();
    console.log(`[ucgf] initialized in ${root}`);
    break;
  }
  case "connect": {
    ensureInit();
    const hostArg = (args.includes("--host") ? args[args.indexOf("--host") + 1] : "all") as
      | "all"
      | "claude"
      | "cursor"
      | "codex"
      | "opencode";
    const knowns = new KnownsAdapter(root);
    const written = knowns.writeHostConfigs(hostArg);
    printJson({ status: "ok", host: hostArg, configs_written: written });
    break;
  }
  case "sync": {
    ensureInit();
    const knowns = new KnownsAdapter(root);
    const db = new MemoryStore(path.join(root, ".ucgf", "ucgf.db"));
    const res = knowns.syncDecisionsToMemory(db, getProjectId(root), getGitSha(root) ?? "NO_GIT");
    db.close();
    printJson({ status: "ok", ...res });
    break;
  }
  case "install-hooks": {
    const hooksDir = path.join(root, ".git", "hooks");
    if (!fs.existsSync(path.join(root, ".git"))) {
      console.error("[ucgf] not a git repository; run git init first");
      process.exit(1);
    }
    fs.mkdirSync(hooksDir, { recursive: true });
    const hookPath = path.join(hooksDir, "pre-commit");
    const hookScript = `#!/bin/sh\n# UCGF pre-commit verification gate\nnode dist/cli/index.js verify --profile STANDARD\n`;
    fs.writeFileSync(hookPath, hookScript, { encoding: "utf8", mode: 0o755 });
    printJson({ status: "ok", hook_installed: hookPath });
    break;
  }
  case "doctor": {
    const nodeMajor = Number(process.versions.node.split(".")[0]);
    let policyOk = false;
    let policyErr: string | null = null;
    try {
      loadPolicy(root);
      policyOk = true;
    } catch (e) {
      policyErr = e instanceof Error ? e.message : String(e);
    }
    const dbPath = path.join(root, ".ucgf", "ucgf.db");
    let dbOk = false;
    if (fs.existsSync(dbPath)) {
      const db = new MemoryStore(dbPath);
      dbOk = db.integrityCheck();
      db.close();
    }
    const audit = new AuditLogger(root);
    const knowns = new KnownsAdapter(root);
    const preCommitHook = path.join(root, ".git", "hooks", "pre-commit");
    const hookInstalled =
      fs.existsSync(preCommitHook) &&
      fs.readFileSync(preCommitHook, "utf8").includes("UCGF pre-commit");
    printJson({
      node_version: process.version,
      node_gte_24: nodeMajor >= 24,
      project_id: getProjectId(root),
      git_sha: getGitSha(root),
      policy_ok: policyOk,
      policy_error: policyErr,
      sqlite_ok: dbOk,
      knowns_available: knowns.isAvailable(),
      git_hook_installed: hookInstalled,
      audit_chain: audit.verifyChain(),
      offline_mode: true,
      enforcement_level: hookInstalled ? "ENFORCEMENT_PARTIAL" : "ADVISORY_ONLY",
    });
    break;
  }
  case "status": {
    const projectId = getProjectId(root);
    const dbPath = path.join(root, ".ucgf", "ucgf.db");
    const knowns = new KnownsAdapter(root);
    const stats = fs.existsSync(dbPath)
      ? (() => {
          const db = new MemoryStore(dbPath);
          const s = db.getStats(projectId);
          const last = db.recallLastVerifiedState(projectId);
          db.close();
          return { stats: s, last_verified: last };
        })()
      : { stats: null, last_verified: null };
    printJson({
      project_id: projectId,
      git_sha: getGitSha(root),
      knowns: {
        available: knowns.isAvailable(),
        decisions: knowns.listItems("decision").length,
        tasks: knowns.listItems("task").length,
        specs: knowns.listItems("spec").length,
      },
      ...stats,
    });
    break;
  }
  case "verify": {
    const policy = loadPolicy(root);
    const profileIdx = args.indexOf("--profile");
    const profile = profileIdx !== -1 ? (args[profileIdx + 1] as RiskProfile) : undefined;
    const res = runVerifyGate({ workspaceRoot: root, policy, requestedProfile: profile });
    const projectId = getProjectId(root);
    const gitSha = getGitSha(root);
    const dbPath = path.join(root, ".ucgf", "ucgf.db");
    if (fs.existsSync(dbPath)) {
      const db = new MemoryStore(dbPath);
      db.recordEvent({
        run_id: `cli_${randomUUID()}`,
        agent_id: "ucgf-cli",
        project_id: projectId,
        git_sha: gitSha ?? "NO_GIT",
        tool_name: "ucgf_verify_gate",
        diff_sha256: res.diff_sha256_after,
        outcome: res.verdict === "READY" ? "ok" : res.verdict === "BLOCKED" ? "blocked" : "incomplete",
      });
      db.close();
    }
    const audit = new AuditLogger(root);
    audit.log({
      action: "ucgf_verify",
      project_id: projectId,
      git_sha: gitSha,
      status: res.verdict,
      summary: `${res.evidence_id} profile=${res.risk_profile}`,
    });
    printJson(res);
    process.exit(res.verdict === "READY" ? 0 : 1);
  }
  case "policy": {
    const sub = args[1] ?? "check";
    if (sub === "check") {
      const policy = loadPolicy(root);
      printJson({ status: "ok", version: policy.version, offline_only: policy.offline_only });
    }
    break;
  }
  case "memory": {
    const sub = args[1] ?? "health";
    if (sub === "health") {
      const db = new MemoryStore(path.join(root, ".ucgf", "ucgf.db"));
      printJson({
        integrity_ok: db.integrityCheck(),
        stats: db.getStats(getProjectId(root)),
      });
      db.close();
    }
    break;
  }
  case "backup": {
    const destDir = path.resolve(args[1] ?? path.join(root, ".ucgf", "backups"));
    fs.mkdirSync(destDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const srcDb = path.join(root, ".ucgf", "ucgf.db");
    if (!fs.existsSync(srcDb)) {
      console.error("[ucgf] no database to back up");
      process.exit(1);
    }
    const target = path.join(destDir, `ucgf_${stamp}.db`);
    fs.copyFileSync(srcDb, target);
    printJson({ status: "ok", backup_path: target });
    break;
  }
  case "restore": {
    const src = args[1];
    if (!src || !fs.existsSync(path.resolve(src))) {
      console.error("[ucgf] backup file required");
      process.exit(1);
    }
    const dest = path.join(root, ".ucgf", "ucgf.db");
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(path.resolve(src), dest);
    printJson({ status: "ok", restored_to: dest });
    break;
  }
  case "serve": {
    await import("../mcp/server.js");
    break;
  }
  default: {
    console.log(
      "Usage: ucgf <init|connect|sync|install-hooks|doctor|status|verify|policy check|memory health|backup|restore|serve>",
    );
  }
}
