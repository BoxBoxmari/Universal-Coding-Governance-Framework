import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

export interface UatCheck {
  id: string;
  name: string;
  passed: boolean;
  detail: string;
}

export interface AbMetric {
  scenario: string;
  variant_a_baseline: { status: "NOT_MEASURED"; issue: string };
  variant_b_ucgf: { passed: boolean; evidence: string };
}

export interface UatAbReport {
  generated_at: string;
  comparator_status: "NO_EXTERNAL_AGENT_COMPARATOR";
  ab_testing: {
    scenarios: number;
    baseline_measured: false;
    ucgf_pass: number;
    note: string;
    results: AbMetric[];
  };
  uat: {
    total_checks: number;
    passed_checks: number;
    all_passed: boolean;
    checks: UatCheck[];
  };
}

export async function runUatAndAb(outPathInput?: string): Promise<{
  report_path: string | null;
  report: UatAbReport;
}> {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-uat-"));
  const cliEntry = path.resolve("dist/cli/index.js");
  const serverEntry = path.resolve("dist/mcp/server.js");
  const checks: UatCheck[] = [];
  const abResults: AbMetric[] = [];

  const runCli = (cliArgs: string[]) =>
    execFileSync(process.execPath, [cliEntry, ...cliArgs], {
      cwd: tmp,
      env: { ...process.env, UCGF_WORKSPACE: tmp },
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });

  try {
    // --- UAT CLI Lifecycle ---
    runCli(["init"]);
    checks.push({
      id: "UAT-CLI-01",
      name: "ucgf init",
      passed: fs.existsSync(path.join(tmp, ".ucgf", "policy.json")) && fs.existsSync(path.join(tmp, ".ucgf", "ucgf.db")),
      detail: "created policy.json and ucgf.db",
    });

    // Seed Knowns decision & task
    fs.mkdirSync(path.join(tmp, ".knowns", "decisions"), { recursive: true });
    fs.mkdirSync(path.join(tmp, ".knowns", "tasks"), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, ".knowns", "decisions", "d1.md"),
      `---\nid: d1\ntitle: Use PostgreSQL\nentity_key: db.primary\nstatus: active\nvalid_at: 2026-01-01T00:00:00.000Z\n---\n\nPrimary DB decision.\n`,
      "utf8",
    );
    fs.writeFileSync(
      path.join(tmp, ".knowns", "tasks", "t1.md"),
      `---\nid: t1\ntitle: Implement auth guard\nstatus: in_progress\nvalid_at: 2026-02-01T00:00:00.000Z\n---\n\nProtect login route.\n`,
      "utf8",
    );

    const syncOut = JSON.parse(runCli(["sync"])) as { synced: number };
    checks.push({
      id: "UAT-CLI-02",
      name: "ucgf sync",
      passed: syncOut.synced === 1,
      detail: `synced=${syncOut.synced}`,
    });

    const rulesOut = JSON.parse(runCli(["compile-rules"])) as { rules_written: string[] };
    checks.push({
      id: "UAT-CLI-03",
      name: "ucgf compile-rules",
      passed: rulesOut.rules_written.length === 4,
      detail: rulesOut.rules_written.join(","),
    });

    const connectOut = JSON.parse(runCli(["connect", "--host", "all"])) as { configs_written: string[] };
    checks.push({
      id: "UAT-CLI-04",
      name: "ucgf connect --host all",
      passed: connectOut.configs_written.length === 4,
      detail: connectOut.configs_written.join(","),
    });

    const hooksOut = JSON.parse(runCli(["install-hooks", "--host", "all"])) as {
      native_hooks: { configs_written: string[] };
    };
    checks.push({
      id: "UAT-CLI-05",
      name: "ucgf install-hooks --host all",
      passed: hooksOut.native_hooks.configs_written.length === 2,
      detail: hooksOut.native_hooks.configs_written.join(","),
    });

    const doctorOut = JSON.parse(runCli(["doctor"])) as { policy_ok: boolean; sqlite_ok: boolean };
    checks.push({
      id: "UAT-CLI-06",
      name: "ucgf doctor",
      passed: doctorOut.policy_ok && doctorOut.sqlite_ok,
      detail: `policy=${doctorOut.policy_ok} sqlite=${doctorOut.sqlite_ok}`,
    });

    const backupOut = JSON.parse(runCli(["backup"])) as { backup_path: string };
    const restoreOut = JSON.parse(runCli(["restore", backupOut.backup_path])) as { status: string };
    checks.push({
      id: "UAT-CLI-07",
      name: "ucgf backup & restore",
      passed: fs.existsSync(backupOut.backup_path) && restoreOut.status === "ok",
      detail: "backup created and restored",
    });

    // --- UAT MCP Full 6 Tools over stdio + A/B Comparison ---
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [serverEntry],
      env: { ...process.env, UCGF_WORKSPACE: tmp, UCGF_AGENT_ID: "uat-client" },
    });
    const client = new Client({ name: "ucgf-uat", version: "1.0.0" });
    const parse = (res: Awaited<ReturnType<typeof client.callTool>>) =>
      JSON.parse((res.content as Array<{ text: string }>)[0]!.text) as {
        status: string;
        error_code: string | null;
        data: Record<string, unknown>;
      };

    await client.connect(transport);
    try {
      // Write source files for A/B impact test
      const w1 = parse(
        await client.callTool({
          name: "ucgf_safe_write",
          arguments: { path: "src/shared.ts", content: "export function fmt(x: string) { return x.trim(); }\n", create_only: true },
        }),
      );
      const w2 = parse(
        await client.callTool({
          name: "ucgf_safe_write",
          arguments: { path: "src/consumer.ts", content: "import { fmt } from './shared.js';\nexport const run = () => fmt(' hi ');\n", create_only: true },
        }),
      );
      const w3 = parse(
        await client.callTool({
          name: "ucgf_safe_write",
          arguments: { path: "src/consumer.test.ts", content: "import { run } from './consumer.js';\nconsole.log(run());\n", create_only: true },
        }),
      );
      checks.push({
        id: "UAT-MCP-01",
        name: "ucgf_safe_write create files",
        passed: w1.status === "ok" && w2.status === "ok" && w3.status === "ok",
        detail: "3 files created with SHA-256 hashes",
      });

      // A/B 1: Superseded decision handling
      const dOld = parse(
        await client.callTool({
          name: "ucgf_memory_record",
          arguments: {
            action: "add",
            scope: "project",
            kind: "decision",
            entity_key: "db.primary",
            content: "Use SQLite WAL instead of PostgreSQL",
            source_ref: "d2",
            valid_at: "2026-06-01T00:00:00.000Z",
          },
        }),
      );
      const activeDb = parse(
        await client.callTool({
          name: "ucgf_memory_recall",
          arguments: { entity_key: "db.primary" },
        }),
      );
      const activeItems = activeDb.data.items as Array<{ content: string }>;
      const ab1Ok = activeItems.length === 1 && activeItems[0]!.content.includes("SQLite WAL");
      abResults.push({
        scenario: "Decision supersession (stale ADR exclusion)",
        variant_a_baseline: { status: "NOT_MEASURED", issue: "flat markdown is expected to return both old PostgreSQL and new SQLite decisions (not executed)" },
        variant_b_ucgf: { passed: ab1Ok, evidence: `active_count=${activeItems.length} latest=${activeItems[0]?.content}` },
      });

      // A/B 2: AST impact & test discovery
      const impact = parse(
        await client.callTool({
          name: "ucgf_impact_check",
          arguments: { targets: ["src/shared.ts"], depth: 2 },
        }),
      );
      const ab2Ok =
        (impact.data.direct_dependents as string[]).includes("src/consumer.ts") &&
        (impact.data.affected_tests as string[]).includes("src/consumer.test.ts");
      abResults.push({
        scenario: "Transitive dependency & affected test discovery",
        variant_a_baseline: { status: "NOT_MEASURED", issue: "naive filename search is expected to miss transitive test file (not executed)" },
        variant_b_ucgf: {
          passed: ab2Ok,
          evidence: `engine=${impact.data.ast_engine} tests=${(impact.data.affected_tests as string[]).join(",")}`,
        },
      });

      // A/B 3: Secret redaction in memory
      const recSecret = parse(
        await client.callTool({
          name: "ucgf_memory_record",
          arguments: {
            action: "add",
            scope: "project",
            kind: "lesson",
            entity_key: "sec.lesson",
            content: "Never commit sk-123456789012345678901234",
            source_ref: "uat",
          },
        }),
      );
      const recalledSecret = parse(
        await client.callTool({
          name: "ucgf_memory_recall",
          arguments: { entity_key: "sec.lesson" },
        }),
      );
      const secretText = (recalledSecret.data.items as Array<{ content: string }>)[0]?.content ?? "";
      const ab3Ok = recSecret.status === "ok" && !secretText.includes("sk-123456789012345678901234");
      abResults.push({
        scenario: "Secret leak prevention on memory write",
        variant_a_baseline: { status: "NOT_MEASURED", issue: "raw notes are expected to store plaintext API keys (not executed)" },
        variant_b_ucgf: { passed: ab3Ok, evidence: `stored="${secretText}"` },
      });

      // A/B 4: Synapse associative recall
      const firstId = dOld.data.id as string;
      const secondId = recSecret.data.id as string;
      parse(
        await client.callTool({
          name: "ucgf_memory_record",
          arguments: {
            action: "link_synapse",
            entity_key: "graph.uat",
            source_ref: "uat",
            src_memory_id: firstId,
            dst_memory_id: secondId,
            synapse_type: "relates_to",
            weight: 0.85,
          },
        }),
      );
      const assoc = parse(
        await client.callTool({
          name: "ucgf_memory_recall",
          arguments: { mode: "associative", seed_ids: [firstId], max_hops: 2 },
        }),
      );
      const ab4Ok = (assoc.data.items as unknown[]).length === 1;
      abResults.push({
        scenario: "Cross-topic associative recall without LLM",
        variant_a_baseline: { status: "NOT_MEASURED", issue: "keyword grep is expected to find 0 unrelated-keyword memories (not executed)" },
        variant_b_ucgf: { passed: ab4Ok, evidence: `spreading_activation_hits=${(assoc.data.items as unknown[]).length}` },
      });

      // Remaining UAT MCP checks: history, events, context_brief, delete_by_scope
      const hist = parse(
        await client.callTool({
          name: "ucgf_memory_recall",
          arguments: { mode: "history", memory_id: (dOld.data.superseded_ids as string[])[0] },
        }),
      );
      checks.push({
        id: "UAT-MCP-02",
        name: "ucgf_memory_recall mode=history",
        passed: hist.status === "ok" && (hist.data.items as unknown[]).length >= 1,
        detail: `history_entries=${(hist.data.items as unknown[]).length}`,
      });

      const events = parse(
        await client.callTool({
          name: "ucgf_memory_recall",
          arguments: { mode: "events", limit: 10 },
        }),
      );
      checks.push({
        id: "UAT-MCP-03",
        name: "ucgf_memory_recall mode=events",
        passed: events.status === "ok" && (events.data.items as unknown[]).length >= 1,
        detail: `events=${(events.data.items as unknown[]).length}`,
      });

      const brief = parse(
        await client.callTool({
          name: "ucgf_context_brief",
          arguments: { task_id: "t1", target_files: ["src/shared.ts"], budget_tokens: 1000 },
        }),
      );
      checks.push({
        id: "UAT-MCP-04",
        name: "ucgf_context_brief",
        passed: brief.status === "ok" && (brief.data.task as { id?: string } | null)?.id === "t1",
        detail: `tokens=${brief.data.token_estimate}`,
      });

      const delScope = parse(
        await client.callTool({
          name: "ucgf_memory_record",
          arguments: { action: "delete_by_scope", scope: "session", entity_key: "cleanup", source_ref: "uat" },
        }),
      );
      checks.push({
        id: "UAT-MCP-05",
        name: "ucgf_memory_record delete_by_scope",
        passed: delScope.status === "ok",
        detail: `deleted=${delScope.data.deleted}`,
      });

      const decayOut = JSON.parse(runCli(["memory", "decay"])) as { status: string };
      checks.push({
        id: "UAT-CLI-08",
        name: "ucgf memory decay",
        passed: decayOut.status === "ok",
        detail: `status=${decayOut.status}`,
      });
    } finally {
      await client.close();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const report: UatAbReport = {
    generated_at: new Date().toISOString(),
    comparator_status: "NO_EXTERNAL_AGENT_COMPARATOR",
    ab_testing: {
      scenarios: abResults.length,
      baseline_measured: false,
      ucgf_pass: abResults.filter((r) => r.variant_b_ucgf.passed).length,
      note: "Issue #15: variants A were NOT executed; entries only describe expected limitations of flat files/grep without UCGF. No baseline pass count is reported.",
      results: abResults,
    },
    uat: {
      total_checks: checks.length,
      passed_checks: checks.filter((c) => c.passed).length,
      all_passed: checks.every((c) => c.passed),
      checks,
    },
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
