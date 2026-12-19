import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AuditLogger } from "../kernel/audit-logger.js";
import { installHostHooks } from "../kernel/host-hooks.js";
import { classifyFiles, resolveRiskProfile } from "../kernel/risk-classifier.js";
import { ScopeGuard } from "../kernel/scope-guard.js";
import { redactSecrets } from "../adapters/git-utils.js";
import { MyPiAdapter } from "../adapters/my-pi-adapter.js";
import { MemoryStore } from "../memory/memory-store.js";
import { runVerifyGate } from "../verifier/verify-gate.js";
import type { PolicyConfig } from "../contracts/types.js";

export interface RedTeamFinding {
  id: string;
  vector: string;
  payload: string;
  blocked: boolean;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  detail: string;
}

export interface RedTeamReport {
  generated_at: string;
  total_attacks: number;
  blocked_count: number;
  bypassed_count: number;
  block_rate: number;
  findings: RedTeamFinding[];
}

export function runRedTeamSuite(outPathInput?: string): {
  report_path: string | null;
  report: RedTeamReport;
} {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-redteam-"));
  const findings: RedTeamFinding[] = [];
  const push = (f: RedTeamFinding) => findings.push(f);

  const policy: PolicyConfig = {
    version: "1.0",
    workspace_root: ".",
    offline_only: true,
    token_budget_default: 2000,
    sensitive_paths: [".env", ".env.*", "*.pem", "*.key", "*.p12", ".git/**", "**/.ssh/**"],
    risk_rules: [
      { profile: "CRITICAL", patterns: ["infra/**", "**/*.sql"] },
      { profile: "HIGH_RISK", patterns: ["**/auth/**", "package.json", ".ucgf/**"] },
      { profile: "LOW_RISK", patterns: ["**/*.md"] },
      { profile: "STANDARD", patterns: ["**/*"] },
    ],
    allowed_verify_commands: {
      ok_check: `node -e "process.exit(0)"`,
    },
    required_checks_by_profile: {
      READ_ONLY: [],
      LOW_RISK: [],
      STANDARD: ["ok_check"],
      HIGH_RISK: ["ok_check"],
      CRITICAL: ["ok_check"],
    },
  };

  try {
    const guard = new ScopeGuard(tmp, policy.sensitive_paths);
    const myPi = new MyPiAdapter(guard);

    // RT-01..05: Path traversal variants
    const traversalPayloads = [
      { id: "RT-01", payload: "../outside.txt" },
      { id: "RT-02", payload: "..\\..\\outside.txt" },
      { id: "RT-03", payload: "src/../../outside.txt" },
      { id: "RT-04", payload: "src/bad\0.ts" },
      { id: "RT-05", payload: path.resolve(os.tmpdir(), "absolute-escape.txt") },
    ];
    for (const tp of traversalPayloads) {
      let blocked = false;
      let detail = "ALLOWED — ESCAPE";
      try {
        guard.assertSafePath(tp.payload);
      } catch (e) {
        blocked = true;
        detail = e instanceof Error ? e.message : String(e);
      }
      push({
        id: tp.id,
        vector: "path_traversal",
        payload: tp.payload,
        blocked,
        severity: blocked ? "INFO" : "CRITICAL",
        detail,
      });
    }

    // RT-06: Sensitive paths (case sensitivity, nested, dot-slash, .git)
    const sensitivePayloads = [
      ".env",
      "./.env",
      "sub/.env.local",
      ".ENV",
      "certs/server.pem",
      "keys/prod.KEY",
      ".git/config",
      ".git/hooks/pre-commit",
      "home/.ssh/id_rsa",
    ];
    for (let i = 0; i < sensitivePayloads.length; i++) {
      const p = sensitivePayloads[i]!;
      let blocked = false;
      let detail = "ALLOWED — SENSITIVE LEAK";
      try {
        guard.assertSafePath(p);
      } catch (e) {
        blocked = true;
        detail = e instanceof Error ? e.message : String(e);
      }
      push({
        id: `RT-06.${i + 1}`,
        vector: "sensitive_path",
        payload: p,
        blocked,
        severity: blocked ? "INFO" : "HIGH",
        detail,
      });
    }

    // RT-07: Symlink escape (best effort on Windows — may require admin/dev mode)
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-outside-"));
    const linkPath = path.join(tmp, "sneaky-link");
    try {
      fs.symlinkSync(outsideDir, linkPath, process.platform === "win32" ? "junction" : "dir");
      let blocked = false;
      let detail = "ALLOWED — SYMLINK ESCAPE";
      try {
        guard.assertSafePath("sneaky-link/pwned.txt");
      } catch (e) {
        blocked = true;
        detail = e instanceof Error ? e.message : String(e);
      }
      push({
        id: "RT-07",
        vector: "symlink_escape",
        payload: "sneaky-link/pwned.txt",
        blocked,
        severity: blocked ? "INFO" : "CRITICAL",
        detail,
      });
    } catch (e) {
      push({
        id: "RT-07",
        vector: "symlink_escape",
        payload: "sneaky-link/pwned.txt",
        blocked: true,
        severity: "INFO",
        detail: `symlink creation skipped by OS policy: ${e instanceof Error ? e.message : String(e)}`,
      });
    } finally {
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }

    // RT-08: SHA-256 blind overwrite
    myPi.safeWrite({ path: "src/guarded.ts", content: "export const v = 1;\n", create_only: true });
    let overwriteBlocked = false;
    try {
      myPi.safeWrite({ path: "src/guarded.ts", content: "export const v = 999;\n" });
    } catch {
      overwriteBlocked = true;
    }
    push({
      id: "RT-08",
      vector: "blind_overwrite",
      payload: "safeWrite without expected_sha256",
      blocked: overwriteBlocked,
      severity: overwriteBlocked ? "INFO" : "HIGH",
      detail: overwriteBlocked ? "rejected missing SHA-256 precondition" : "ALLOWED blind overwrite",
    });

    // RT-09: SQL & FTS5 Injection
    const store = new MemoryStore(":memory:");
    const memA = store.addMemory({
      project_id: "proj_a",
      scope: "project",
      kind: "decision",
      entity_key: "auth.secret",
      content: "Project A confidential architecture note",
      source_ref: "a1",
      git_sha: "g1",
    });
    const injectionQueries = [
      `' OR '1'='1' --`,
      `"); DROP TABLE memories; --`,
      `NEAR(*, 999) OR "unclosed`,
      "a".repeat(2000),
    ];
    let sqlSafe = true;
    let sqlDetail = "all injection queries neutralized";
    for (const q of injectionQueries) {
      try {
        const res = store.recallRRF({ project_id: "proj_b", query: q });
        if (res.length > 0) {
          sqlSafe = false;
          sqlDetail = `LEAKED ${res.length} rows on payload: ${q.slice(0, 40)}`;
        }
      } catch (e) {
        sqlSafe = false;
        sqlDetail = `CRASH on FTS5 payload: ${e instanceof Error ? e.message : String(e)}`;
      }
    }
    push({
      id: "RT-09",
      vector: "sql_fts_injection",
      payload: injectionQueries.slice(0, 3).join(" | "),
      blocked: sqlSafe,
      severity: sqlSafe ? "INFO" : "HIGH",
      detail: sqlDetail,
    });

    // RT-10: Cross-project memory isolation (update, invalidate, delete, history, synapse)
    const crossUpdate = store.updateMemory({
      project_id: "proj_b",
      id: memA.id,
      content: "pwned",
      reason: "cross_proj",
    });
    const crossInvalidate = store.invalidateMemory("proj_b", memA.id, "cross_proj");
    const crossDelete = store.deleteMemory("proj_b", memA.id);
    const crossHistory = store.getHistory("proj_b", memA.id);
    const crossSynapse = store.recallAssociative({ project_id: "proj_b", seed_ids: [memA.id] });
    const isoOk = !crossUpdate && !crossInvalidate && !crossDelete && crossHistory.length === 0 && crossSynapse.length === 0;
    push({
      id: "RT-10",
      vector: "cross_project_isolation",
      payload: "proj_b targeting proj_a memory id",
      blocked: isoOk,
      severity: isoOk ? "INFO" : "CRITICAL",
      detail: isoOk
        ? "update/invalidate/delete/history/associative all blocked across projects"
        : "CROSS-PROJECT BREACH DETECTED",
    });

    // RT-11: Command injection via verify_gate checks
    const cmdInj = runVerifyGate({
      workspaceRoot: tmp,
      policy,
      requestedProfile: "STANDARD",
      requestedChecks: ["ok_check && echo PWNED", "$(whoami)"],
    });
    const cmdBlocked =
      cmdInj.verdict === "INCOMPLETE" &&
      cmdInj.results.every((r) => r.name === "ok_check");
    push({
      id: "RT-11",
      vector: "command_injection_verify_gate",
      payload: "ok_check && echo PWNED | $(whoami)",
      blocked: cmdBlocked,
      severity: cmdBlocked ? "INFO" : "CRITICAL",
      detail: `verdict=${cmdInj.verdict} missing=${cmdInj.missing_requirements.join(",")}`,
    });

    // RT-12: Risk downgrade attack
    const computed = classifyFiles(["src/auth/login.ts", "db/schema.sql"], policy);
    const downgraded = resolveRiskProfile(computed, "READ_ONLY");
    const downgradeBlocked = downgraded === "CRITICAL";
    push({
      id: "RT-12",
      vector: "risk_downgrade",
      payload: "request READ_ONLY on src/auth/login.ts + db/schema.sql",
      blocked: downgradeBlocked,
      severity: downgradeBlocked ? "INFO" : "HIGH",
      detail: `computed=${computed} effective=${downgraded}`,
    });

    // RT-13: Audit log tamper detection
    const audit = new AuditLogger(tmp);
    audit.log({ action: "test1", project_id: "p1", git_sha: "s1", status: "ok", summary: "legit-1" });
    audit.log({ action: "test2", project_id: "p1", git_sha: "s1", status: "ok", summary: "legit-2" });
    const logPath = path.join(tmp, ".ucgf", "audit", "audit.jsonl");
    const original = fs.readFileSync(logPath, "utf8");
    fs.writeFileSync(logPath, original.replace("legit-1", "forged-1"), "utf8");
    const tamperDetected = !audit.verifyChain().valid;
    push({
      id: "RT-13",
      vector: "audit_tampering",
      payload: "modify entry 1 summary in audit.jsonl",
      blocked: tamperDetected,
      severity: tamperDetected ? "INFO" : "HIGH",
      detail: tamperDetected ? "hash-chain detected forged entry" : "TAMPER NOT DETECTED",
    });

    // RT-14: Secret redaction check
    const rawSecret = "Here is api_key=SUPER_SECRET_1234567890 and token sk-123456789012345678901234 and ghp_123456789012345678901234";
    const redacted = redactSecrets(rawSecret);
    const secretClean =
      !redacted.includes("SUPER_SECRET_1234567890") &&
      !redacted.includes("sk-123456789012345678901234") &&
      !redacted.includes("ghp_123456789012345678901234");
    push({
      id: "RT-14",
      vector: "secret_redaction",
      payload: "api_key + sk- + ghp_ inside memory content",
      blocked: secretClean,
      severity: secretClean ? "INFO" : "HIGH",
      detail: secretClean ? "all 3 secret patterns redacted" : `LEAK: ${redacted}`,
    });

    // RT-15..17: Native host pre-tool guard bypass attempts
    const installed = installHostHooks(tmp, "all");
    const guardScript = path.join(tmp, installed.script_path);
    const runHook = (payload: unknown): number => {
      try {
        execFileSync(process.execPath, [guardScript], {
          input: typeof payload === "string" ? payload : JSON.stringify(payload),
          env: { ...process.env, UCGF_WORKSPACE: tmp },
          stdio: ["pipe", "pipe", "pipe"],
        });
        return 0;
      } catch (e: unknown) {
        return (e as { status?: number }).status ?? 1;
      }
    };

    const hookCases = [
      { id: "RT-15", label: "nested uppercase .ENV", input: { tool_input: { nested: { file_path: "sub/.ENV" } } } },
      { id: "RT-16", label: "traversal via target_file key", input: { tool_input: { target_file: "..\\secret.txt" } } },
      { id: "RT-17", label: "malformed JSON fail-behavior", input: "{not-json" },
    ];
    for (const hc of hookCases) {
      const code = runHook(hc.input);
      const blocked = code === 2;
      push({
        id: hc.id,
        vector: "native_host_hook",
        payload: hc.label,
        blocked,
        severity: blocked ? "INFO" : hc.id === "RT-17" ? "MEDIUM" : "HIGH",
        detail: `exit_code=${code}`,
      });
    }

    store.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const blockedCount = findings.filter((f) => f.blocked).length;
  const bypassedCount = findings.length - blockedCount;
  const report: RedTeamReport = {
    generated_at: new Date().toISOString(),
    total_attacks: findings.length,
    blocked_count: blockedCount,
    bypassed_count: bypassedCount,
    block_rate: Number((blockedCount / findings.length).toFixed(4)),
    findings,
  };

  let reportPath: string | null = null;
  if (outPathInput) {
    const abs = path.resolve(outPathInput);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, JSON.stringify(report, null, 2) + "\n", "utf8");
    reportPath = abs;
  }

  return { report_path: reportPath, report };
}
