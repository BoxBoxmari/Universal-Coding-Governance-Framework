#!/usr/bin/env node
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getDiffSha256, getGitSha, getPolicySha256, getProjectId } from "../adapters/git-utils.js";
import { KnownsAdapter } from "../adapters/knowns-adapter.js";
import { probeExternalEngines } from "../adapters/ts-ast-engine.js";
import { AuditLogger } from "../kernel/audit-logger.js";
import { ADVISORY_LOCAL_NOTE, ADVISORY_LOCAL_PROFILES } from "../kernel/trust-boundary.js";
import { GOVERNANCE_FLOOR_PATHS, missingFloorPaths } from "../kernel/governance-floor.js";
import { detectHostHooks, installHostHooks } from "../kernel/host-hooks.js";
import { defaultPolicy } from "../kernel/default-policy.js";
import { loadPolicy } from "../kernel/policy-loader.js";
import { MemoryStore } from "../memory/memory-store.js";
import { runDeterministicBenchmark } from "../ops/benchmark.js";
import { runRedTeamSuite } from "../ops/redteam.js";
import { buildWindowsOfflineBundle, generateSbomAndLicenseAudit } from "../ops/release-tools.js";
import { runStressTest } from "../ops/stress-test.js";
import { runUatAndAb } from "../ops/uat-ab.js";
import { runCiRecheck } from "../verifier/ci-recheck.js";
import { runVerifyGate } from "../verifier/verify-gate.js";
import { RiskProfileSchema, type RiskProfile } from "../contracts/types.js";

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
    fs.writeFileSync(policyPath, JSON.stringify(defaultPolicy(), null, 2) + "\n", "utf8");
  }
  // issue #10: keep UCGF runtime artifacts out of git status so `ucgf init`
  // does not turn every verify into HIGH_RISK and memory writes do not change
  // the workspace snapshot. `policy.json` stays tracked/visible on purpose.
  const gitignorePath = path.join(root, ".gitignore");
  const marker = "# UCGF runtime artifacts (managed by ucGF)";
  const runtimeEntries = [
    ".ucgf/ucgf.db",
    ".ucgf/ucgf.db-wal",
    ".ucgf/ucgf.db-shm",
    ".ucgf/evidence/",
    ".ucgf/audit/",
    ".ucgf/backups/",
    ".ucgf/release/",
    ".ucgf/hooks/",
  ];
  const currentIgnore = fs.existsSync(gitignorePath) ? fs.readFileSync(gitignorePath, "utf8") : "";
  if (!currentIgnore.includes(marker)) {
    const prefix = currentIgnore.length > 0 && !currentIgnore.endsWith("\n") ? "\n" : "";
    const spacer = currentIgnore.length > 0 ? "\n" : "";
    fs.writeFileSync(
      gitignorePath,
      `${currentIgnore}${prefix}${spacer}${marker}\n${runtimeEntries.join("\n")}\n`,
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
    try {
      const written = knowns.writeHostConfigs(hostArg);
      printJson({ status: "ok", host: hostArg, configs_written: written });
    } catch (err) {
      console.error(`[ucgf] ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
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
    let hookBackupPath: string | null = null;
    if (fs.existsSync(path.join(root, ".git"))) {
      const hooksDir = path.join(root, ".git", "hooks");
      fs.mkdirSync(hooksDir, { recursive: true });
      gitHookPath = path.join(hooksDir, "pre-commit");
      const cliAbsPosix = path.resolve(installationRoot, "dist/cli/index.js").replace(/\\/g, "/");
      const hookScript = `#!/bin/sh\n# UCGF pre-commit verification gate\nUCGF_WORKSPACE="$(pwd)" node "${cliAbsPosix}" verify --profile STANDARD\n`;
      // issue #7: never silently replace an existing hook; keep a timestamped backup.
      if (fs.existsSync(gitHookPath)) {
        const existingHook = fs.readFileSync(gitHookPath, "utf8");
        if (existingHook !== hookScript) {
          hookBackupPath = path.join(hooksDir, `pre-commit.ucgf-backup-${Date.now()}.bak`);
          fs.copyFileSync(gitHookPath, hookBackupPath);
        }
      }
      fs.writeFileSync(gitHookPath, hookScript, { encoding: "utf8", mode: 0o755 });
    }
    try {
      const native = installHostHooks(root, hostArg);
      printJson({
        status: "ok",
        git_hook_installed: gitHookPath,
        git_hook_backup: hookBackupPath,
        native_hooks: native,
      });
    } catch (err) {
      console.error(`[ucgf] ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
    break;
  }
  case "doctor": {
    const nodeMajor = Number(process.versions.node.split(".")[0]);
    let policyOk = false;
    let policyErr: string | null = null;
    let missingFloor: string[] = [];
    let advisoryLocalProfiles: string[] = [];
    try {
      const loaded = loadPolicy(root);
      missingFloor = missingFloorPaths(loaded.sensitive_paths);
      advisoryLocalProfiles = [
        ...new Set(
          loaded.risk_rules
            .map((r) => r.profile)
            .filter((p) => ADVISORY_LOCAL_PROFILES.includes(p)),
        ),
      ];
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
    const auditChain = audit.verifyChain();
    const warnings: string[] = [];
    if (policyOk && missingFloor.length > 0) {
      warnings.push(
        `policy.json predates the governance floor (missing ${missingFloor.join(", ")}); UCGF enforces these paths anyway. Add them to sensitive_paths to make the policy file match.`,
      );
    }
    if (hostHooks.guard_script && !hostHooks.guard_script_current) {
      warnings.push("pre-tool guard script is outdated or modified; re-run `ucgf install-hooks`.");
    }
    if (advisoryLocalProfiles.length > 0) {
      warnings.push(ADVISORY_LOCAL_NOTE);
    }
    if (!auditChain.valid) {
      warnings.push(`audit chain invalid (${auditChain.reason ?? "unknown"}); investigate before \`ucgf audit reanchor\`.`);
    }
    printJson({
      node_version: process.version,
      node_gte_24: nodeMajor >= 24,
      project_id: getProjectId(root),
      git_sha: getGitSha(root),
      policy_ok: policyOk,
      policy_error: policyErr,
      governance_floor: {
        enforced_in_code: true,
        policy_complete: policyOk && missingFloor.length === 0,
        missing_in_policy: missingFloor,
      },
      sqlite_ok: dbOk,
      knowns_available: knowns.isAvailable(),
      git_hook_installed: hookInstalled,
      host_hooks: hostHooks,
      host_enforcement_verified: false,
      // Roadmap #16: profiles whose local verdicts need re-verification
      // outside the workspace before they count as approval.
      trust_boundary: {
        advisory_local_profiles: advisoryLocalProfiles,
      },
      audit_chain: auditChain,
      engines: probeExternalEngines(),
      offline_mode: true,
      enforcement_level: enforcement,
      warnings,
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
    let profile: RiskProfile | undefined;
    if (profileIdx !== -1) {
      const rawProfile = args[profileIdx + 1];
      const parsed = RiskProfileSchema.safeParse(rawProfile);
      if (!parsed.success) {
        console.error(
          `[ucgf] invalid --profile value: ${JSON.stringify(rawProfile)} (expected one of ${RiskProfileSchema.options.join(", ")})`,
        );
        process.exit(2);
      }
      profile = parsed.data;
    }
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
  case "ci-verify": {
    // Roadmap #16, Phase 1: re-check a pull request against the merge base's
    // policy. Run it in CI from a build of the base branch, never from the PR.
    const baseIdx = args.indexOf("--base");
    const baseRef = baseIdx !== -1 ? args[baseIdx + 1] : undefined;
    if (!baseRef || baseRef.startsWith("--")) {
      console.error("[ucgf] ci-verify requires --base <ref> (for example origin/main)");
      process.exit(2);
    }
    const profileIdx = args.indexOf("--profile");
    let profile: RiskProfile | undefined;
    if (profileIdx !== -1) {
      const parsed = RiskProfileSchema.safeParse(args[profileIdx + 1]);
      if (!parsed.success) {
        console.error(
          `[ucgf] invalid --profile value: ${JSON.stringify(args[profileIdx + 1])} (expected one of ${RiskProfileSchema.options.join(", ")})`,
        );
        process.exit(2);
      }
      profile = parsed.data;
    }
    const prepIdx = args.indexOf("--prepare");
    const prepareCommand = prepIdx !== -1 ? args[prepIdx + 1] : undefined;
    if (prepIdx !== -1 && (!prepareCommand || prepareCommand.startsWith("--"))) {
      console.error("[ucgf] --prepare requires a command (for example \"npm ci && npm run build\")");
      process.exit(2);
    }
    const res = runCiRecheck({ workspaceRoot: root, baseRef, requestedProfile: profile, prepareCommand });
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
    if (!src) {
      console.error("[ucgf] backup file required");
      process.exit(1);
    }
    const srcAbs = path.resolve(src);
    const dest = path.join(root, ".ucgf", "ucgf.db");
    const force = args.includes("--force");
    if (!fs.existsSync(srcAbs)) {
      console.error("[ucgf] backup file not found");
      process.exit(1);
    }
    // issue #12: reject restoring a database onto itself, including symlink and
    // hardlink aliases, before touching the live database.
    const sameFile = (a: string, b: string): boolean => {
      if (!fs.existsSync(a) || !fs.existsSync(b)) return false;
      try {
        if (fs.realpathSync(a) === fs.realpathSync(b)) return true;
      } catch {
        // fall through to the inode comparison
      }
      try {
        const sa = fs.statSync(a);
        const sb = fs.statSync(b);
        return sa.dev === sb.dev && sa.ino !== 0 && sa.ino === sb.ino;
      } catch {
        return false;
      }
    };
    if (sameFile(srcAbs, dest)) {
      console.error(
        "[ucgf] refusing restore: source and destination are the same file (including symlink/hardlink aliases)",
      );
      process.exit(1);
    }
    // issue #12: validate the backup BEFORE touching the live database.
    const srcCheck = MemoryStore.verifyDatabaseFile(srcAbs);
    if (!srcCheck.ok) {
      console.error(`[ucgf] refusing restore: backup failed integrity_check (${srcCheck.detail})`);
      process.exit(1);
    }
    // A live server/CLI holding the DB leaves WAL/SHM files that would be
    // replayed against the restored file. Refuse unless explicitly forced.
    if (!force && (fs.existsSync(`${dest}-wal`) || fs.existsSync(`${dest}-shm`))) {
      console.error(
        "[ucgf] refusing restore: WAL/SHM files exist next to the target DB (stop the MCP server/CLI using this workspace, or pass --force after confirming no process is running)",
      );
      process.exit(1);
    }
    // Sidecars are removed only after staging and backup succeeded. Capture
    // whether stale files existed before any DB open/backup step can remove them.
    const staleWalShmRemoved =
      fs.existsSync(`${dest}-wal`) || fs.existsSync(`${dest}-shm`);
    fs.mkdirSync(path.dirname(dest), { recursive: true });

    // Stage the replacement next to the destination and verify it BEFORE
    // touching the live DB, then atomically rename it into place.
    const stagePath = path.join(
      path.dirname(dest),
      `.ucgf-restore-${process.pid}-${randomUUID()}.db`,
    );
    const cleanupStage = (): void => {
      for (const p of [stagePath, `${stagePath}-wal`, `${stagePath}-shm`, `${stagePath}-journal`]) {
        try {
          fs.rmSync(p, { force: true });
        } catch {
          // best-effort cleanup
        }
      }
    };
    let preRestoreBackup: string | null = null;
    try {
      fs.copyFileSync(srcAbs, stagePath);
      const stagedCheck = MemoryStore.verifyDatabaseFile(stagePath);
      if (!stagedCheck.ok) {
        throw new Error(`staged restore failed integrity_check (${stagedCheck.detail})`);
      }

      // Always back up an existing destination, even if it fails verification;
      // abort the restore if the backup cannot be produced.
      if (fs.existsSync(dest)) {
        const backupDir = path.join(root, ".ucgf", "backups");
        fs.mkdirSync(backupDir, { recursive: true });
        const stamp = new Date().toISOString().replace(/[:.]/g, "-");
        preRestoreBackup = path.join(backupDir, `pre-restore-${stamp}.db`);
        try {
          if (MemoryStore.verifyDatabaseFile(dest).ok) {
            const current = new MemoryStore(dest);
            try {
              current.backupTo(preRestoreBackup);
            } finally {
              current.close();
            }
          } else {
            fs.copyFileSync(dest, preRestoreBackup);
          }
        } catch (err) {
          try {
            fs.rmSync(preRestoreBackup, { force: true });
          } catch {
            // ignore cleanup failure
          }
          preRestoreBackup = null;
          throw new Error(
            `pre-restore backup failed: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }

      // Sidecars are removed only after staging and backup succeeded.
      for (const p of [`${dest}-wal`, `${dest}-shm`]) {
        fs.rmSync(p, { force: true });
      }
      fs.renameSync(stagePath, dest);
      cleanupStage();

      const restoredCheck = MemoryStore.verifyDatabaseFile(dest);
      if (!restoredCheck.ok) {
        throw new Error(
          `restore produced an invalid database: ${restoredCheck.detail}` +
            (preRestoreBackup ? ` (previous database backed up at ${preRestoreBackup})` : ""),
        );
      }
      printJson({
        status: "ok",
        restored_to: dest,
        backup_integrity_checked: true,
        pre_restore_backup: preRestoreBackup,
        stale_wal_shm_removed: staleWalShmRemoved,
      });
    } catch (err) {
      cleanupStage();
      const message = err instanceof Error ? err.message : String(err);
      const backupNote = preRestoreBackup
        ? ` (pre-restore backup: ${preRestoreBackup})`
        : "";
      console.error(`[ucgf] restore failed: ${message}${backupNote}`);
      process.exit(1);
    }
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
    try {
      const res = buildWindowsOfflineBundle(root, outDir);
      printJson({ status: "ok", ...res });
    } catch (err) {
      console.error(`[ucgf] bundle refused: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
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
  case "audit": {
    if (args[1] !== "reanchor") {
      console.error("Usage: ucgf audit reanchor --reason <text>");
      process.exit(2);
    }
    const reasonIdx = args.indexOf("--reason");
    const reason = reasonIdx !== -1 ? args[reasonIdx + 1] : undefined;
    if (!reason) {
      console.error("[ucgf] audit reanchor requires --reason <text> (recorded in the audit chain)");
      process.exit(2);
    }
    try {
      const entry = new AuditLogger(root).reanchor({
        project_id: getProjectId(root),
        git_sha: getGitSha(root),
        reason,
      });
      printJson({ status: "ok", reanchored_at: entry.timestamp, entry_hash: entry.entry_hash });
    } catch (err) {
      console.error(`[ucgf] ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
    break;
  }
  case "serve": {
    const { startMcpServer } = await import("../mcp/server.js");
    await startMcpServer(root);
    break;
  }
  default: {
    // An unknown command must fail: a CI step that calls a command this build
    // does not have (for example `ci-verify` on an older release) would
    // otherwise pass as green.
    console.error(`[ucgf] unknown command: ${JSON.stringify(cmd)}`);
    console.error(
      "Usage: ucgf <init|connect|sync|compile-rules|install-hooks|doctor|status|verify|ci-verify --base <ref> [--prepare <cmd>]|policy check|memory health|memory decay|audit reanchor|sbom|bundle|benchmark|stress|uat|redteam|backup|restore|serve>",
    );
    process.exit(2);
  }
}
