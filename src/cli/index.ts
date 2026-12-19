#!/usr/bin/env node
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getDiffSha256, getGitSha, getPolicySha256, getProjectId } from "../adapters/git-utils.js";
import { KnownsAdapter } from "../adapters/knowns-adapter.js";
import { probeExternalEngines } from "../adapters/ts-ast-engine.js";
import { AuditLogger } from "../kernel/audit-logger.js";
import { detectHostHooks, installHostHooks } from "../kernel/host-hooks.js";
import { loadPolicy } from "../kernel/policy-loader.js";
import { MemoryStore } from "../memory/memory-store.js";
import { runDeterministicBenchmark } from "../ops/benchmark.js";
import { runRedTeamSuite } from "../ops/redteam.js";
import { buildWindowsOfflineBundle, generateSbomAndLicenseAudit } from "../ops/release-tools.js";
import { runStressTest } from "../ops/stress-test.js";
import { runUatAndAb } from "../ops/uat-ab.js";
import { runVerifyGate } from "../verifier/verify-gate.js";
import type { RiskProfile } from "../contracts/types.js";

const root = path.resolve(process.env.UCGF_WORKSPACE ?? process.cwd());
const installationRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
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
  case "compile-rules": {
    const knowns = new KnownsAdapter(root);
    const written = knowns.compileRules();
    printJson({ status: "ok", rules_written: written });
    break;
  }
  case "install-hooks": {
    const hostArg = (args.includes("--host") ? args[args.indexOf("--host") + 1] : "all") as
      | "all"
      | "claude"
      | "codex";
    let gitHookPath: string | null = null;
    if (fs.existsSync(path.join(root, ".git"))) {
      const hooksDir = path.join(root, ".git", "hooks");
      fs.mkdirSync(hooksDir, { recursive: true });
      gitHookPath = path.join(hooksDir, "pre-commit");
      const cliAbsPosix = path.resolve(installationRoot, "dist/cli/index.js").replace(/\\/g, "/");
      const hookScript = `#!/bin/sh\n# UCGF pre-commit verification gate\nUCGF_WORKSPACE="$(pwd)" node "${cliAbsPosix}" verify --profile STANDARD\n`;
      fs.writeFileSync(gitHookPath, hookScript, { encoding: "utf8", mode: 0o755 });
    }
    const native = installHostHooks(root, hostArg);
    printJson({ status: "ok", git_hook_installed: gitHookPath, native_hooks: native });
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
    const hostHooks = detectHostHooks(root);
    const anyHookConfigured = hookInstalled || hostHooks.claude_hook || hostHooks.codex_hook;
    // Honest enforcement reporting (UCGF-011): static file presence never proves HOST_ENFORCED
    const enforcement = anyHookConfigured ? "ENFORCEMENT_PARTIAL" : "ADVISORY_ONLY";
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
      host_hooks: hostHooks,
      host_enforcement_verified: false,
      audit_chain: audit.verifyChain(),
      engines: probeExternalEngines(),
      offline_mode: true,
      enforcement_level: enforcement,
    });
    break;
  }
  case "status": {
    const projectId = getProjectId(root);
    const dbPath = path.join(root, ".ucgf", "ucgf.db");
    const knowns = new KnownsAdapter(root);
    const currentGitSha = getGitSha(root);
    const currentDiffSha = getDiffSha256(root);
    const stats = fs.existsSync(dbPath)
      ? (() => {
          const db = new MemoryStore(dbPath);
          const s = db.getStats(projectId);
          const last = db.recallLastVerifiedState(projectId);
          const lastAttempt = db.recallLastGateAttempt(projectId);
          db.close();
          const lastValid = Boolean(
            last &&
              last.outcome === "ok" &&
              last.git_sha === (currentGitSha ?? "NO_GIT") &&
              last.diff_sha256 === currentDiffSha,
          );
          return {
            stats: s,
            last_verified: last,
            last_verified_currently_valid: lastValid,
            last_gate_attempt: lastAttempt,
          };
        })()
      : {
          stats: null,
          last_verified: null,
          last_verified_currently_valid: false,
          last_gate_attempt: null,
        };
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
    const policySha = getPolicySha256(root);
    const profileIdx = args.indexOf("--profile");
    const profile = profileIdx !== -1 ? (args[profileIdx + 1] as RiskProfile) : undefined;
    const res = runVerifyGate({
      workspaceRoot: root,
      policy,
      requestedProfile: profile,
      expectedPolicySha: policySha,
    });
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
    const db = new MemoryStore(path.join(root, ".ucgf", "ucgf.db"));
    if (sub === "health") {
      printJson({
        integrity_ok: db.integrityCheck(),
        stats: db.getStats(getProjectId(root)),
      });
    } else if (sub === "decay") {
      const res = db.applyEbbinghausDecay({ project_id: getProjectId(root) });
      printJson({ status: "ok", ...res });
    }
    db.close();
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
    const db = new MemoryStore(srcDb);
    db.backupTo(target);
    db.close();
    printJson({ status: "ok", backup_path: target, method: "sqlite_vacuum_into" });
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
  case "sbom": {
    const outDir = args[1];
    const res = generateSbomAndLicenseAudit(root, outDir);
    printJson({
      status: "ok",
      sbom_path: res.sbom_path,
      audit_path: res.audit_path,
      total_packages: res.report.total_packages,
      runtime_packages: res.report.runtime_packages,
      dev_packages: res.report.dev_packages,
      by_license: res.report.by_license,
      flagged_copyleft: res.report.flagged_copyleft,
      unknown_licenses: res.report.unknown_licenses,
    });
    break;
  }
  case "bundle": {
    const outDir = args[1];
    const res = buildWindowsOfflineBundle(root, outDir);
    printJson({ status: "ok", ...res });
    break;
  }
  case "benchmark": {
    const outPath = args[1] ?? path.join(root, ".ucgf", "release", "benchmark-report.json");
    const res = runDeterministicBenchmark(outPath);
    printJson({ status: "ok", report_path: res.report_path, report: res.report });
    break;
  }
  case "stress": {
    const outPath = args[1] ?? path.join(root, ".ucgf", "release", "stress-report.json");
    const res = runStressTest(outPath);
    printJson({ status: res.report.all_passed ? "ok" : "failed", report_path: res.report_path, report: res.report });
    process.exit(res.report.all_passed ? 0 : 1);
  }
  case "uat": {
    const outPath = args[1] ?? path.join(root, ".ucgf", "release", "uat-ab-report.json");
    const res = await runUatAndAb(outPath);
    printJson({ status: res.report.uat.all_passed ? "ok" : "failed", report_path: res.report_path, report: res.report });
    process.exit(res.report.uat.all_passed ? 0 : 1);
  }
  case "redteam": {
    const outPath = args[1] ?? path.join(root, ".ucgf", "release", "redteam-report.json");
    const res = runRedTeamSuite(outPath);
    printJson({ status: res.report.bypassed_count === 0 ? "ok" : "findings", report_path: res.report_path, report: res.report });
    process.exit(res.report.bypassed_count === 0 ? 0 : 1);
  }
  case "serve": {
    const { startMcpServer } = await import("../mcp/server.js");
    await startMcpServer(root);
    break;
  }
  default: {
    console.log(
      "Usage: ucgf <init|connect|sync|compile-rules|install-hooks|doctor|status|verify|policy check|memory health|memory decay|sbom|bundle|benchmark|stress|uat|redteam|backup|restore|serve>",
    );
  }
}
