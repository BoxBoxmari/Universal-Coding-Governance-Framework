import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { CodeGraphAdapter } from "../adapters/codegraph-adapter.js";
import { MyPiAdapter } from "../adapters/my-pi-adapter.js";
import { AuditLogger } from "../kernel/audit-logger.js";
import { ScopeGuard } from "../kernel/scope-guard.js";
import { MemoryStore } from "../memory/memory-store.js";

export interface StressPhaseResult {
  phase: string;
  operations: number;
  duration_ms: number;
  ops_per_sec: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  passed: boolean;
  detail: string;
}

export interface StressReport {
  generated_at: string;
  node_version: string;
  total_duration_ms: number;
  peak_rss_mb: number;
  heap_used_mb: number;
  all_passed: boolean;
  phases: StressPhaseResult[];
}

function pct(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number((sorted[idx] ?? 0).toFixed(3));
}

function summarize(
  phase: string,
  latencies: number[],
  durationMs: number,
  passed: boolean,
  detail: string,
): StressPhaseResult {
  return {
    phase,
    operations: latencies.length,
    duration_ms: Number(durationMs.toFixed(2)),
    ops_per_sec: Number(((latencies.length / Math.max(durationMs, 1)) * 1000).toFixed(1)),
    p50_ms: pct(latencies, 50),
    p95_ms: pct(latencies, 95),
    p99_ms: pct(latencies, 99),
    passed,
    detail,
  };
}

export function runStressTest(outPathInput?: string): {
  report_path: string | null;
  report: StressReport;
} {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-stress-"));
  const phases: StressPhaseResult[] = [];
  const totalStart = performance.now();

  try {
    const store = new MemoryStore(path.join(tmp, ".ucgf", "ucgf.db"));
    const memoryIds: string[] = [];

    // Phase 1: 400 SQLite memory inserts + FTS5 indexing
    {
      const lats: number[] = [];
      const pStart = performance.now();
      for (let i = 0; i < 400; i++) {
        const s = performance.now();
        const res = store.addMemory({
          project_id: "stress_proj",
          scope: i % 3 === 0 ? "session" : "project",
          kind: i % 4 === 0 ? "failure_sig" : "decision",
          entity_key: `module.k${i % 80}`,
          content: `Deterministic stress record ${i} covering SQLite WAL FTS5 indexing and recovery`,
          source_ref: `stress:${i}`,
          git_sha: `sha_${i}`,
          files: [`src/mod_${i % 20}.ts`],
          error_sig: i % 4 === 0 ? `ERR_STRESS_${i % 10}` : undefined,
        });
        memoryIds.push(res.id);
        lats.push(performance.now() - s);
      }
      const dur = performance.now() - pStart;
      phases.push(
        summarize(
          "sqlite_memory_write_fts",
          lats,
          dur,
          store.integrityCheck(),
          `inserted=${memoryIds.length} integrity=ok`,
        ),
      );
    }

    // Phase 2: 200 RRF hybrid queries (FTS5 + file + recency)
    {
      const lats: number[] = [];
      const pStart = performance.now();
      let totalHits = 0;
      for (let i = 0; i < 200; i++) {
        const s = performance.now();
        const hits = store.recallRRF({
          project_id: "stress_proj",
          query: `stress record ${i % 40}`,
          file_path: `src/mod_${i % 20}.ts`,
          neighbor_files: [`src/mod_${(i + 1) % 20}.ts`],
          limit: 10,
        });
        totalHits += hits.length;
        lats.push(performance.now() - s);
      }
      const dur = performance.now() - pStart;
      phases.push(
        summarize("sqlite_rrf_recall", lats, dur, totalHits > 0, `total_hits=${totalHits}`),
      );
    }

    // Phase 3: 200 neural-memory synapse links + 100 spreading activation queries + decay
    {
      const lats: number[] = [];
      const pStart = performance.now();
      for (let i = 0; i < 200; i++) {
        const s = performance.now();
        const a = memoryIds[i % memoryIds.length]!;
        const b = memoryIds[(i + 7) % memoryIds.length]!;
        store.linkSynapse({
          project_id: "stress_proj",
          src_memory_id: a,
          dst_memory_id: b,
          synapse_type: i % 2 === 0 ? "relates_to" : "fixes",
          weight: 0.7,
        });
        lats.push(performance.now() - s);
      }
      const assocLats: number[] = [];
      let assocHits = 0;
      for (let i = 0; i < 100; i++) {
        const s = performance.now();
        const res = store.recallAssociative({
          project_id: "stress_proj",
          seed_ids: [memoryIds[i % memoryIds.length]!],
          max_hops: 2,
          limit: 10,
        });
        assocHits += res.length;
        assocLats.push(performance.now() - s);
      }
      const decay = store.applyEbbinghausDecay({
        project_id: "stress_proj",
        half_life_days: 30,
        now_iso: new Date(Date.now() + 86_400_000 * 60).toISOString(),
      });
      const dur = performance.now() - pStart;
      phases.push(
        summarize(
          "neural_synapse_and_activation",
          [...lats, ...assocLats],
          dur,
          assocHits > 0,
          `assoc_hits=${assocHits} decayed=${decay.decayed} pruned=${decay.pruned}`,
        ),
      );
    }

    // Phase 4: 500 execution_events + 300 AuditLogger hash-chain entries + verify
    {
      const audit = new AuditLogger(tmp);
      const lats: number[] = [];
      const pStart = performance.now();
      for (let i = 0; i < 500; i++) {
        const s = performance.now();
        store.recordEvent({
          run_id: `run_${i % 10}`,
          agent_id: `agent_${i % 4}`,
          project_id: "stress_proj",
          git_sha: `sha_${i}`,
          tool_name: i % 2 === 0 ? "ucgf_context_brief" : "ucgf_verify_gate",
          outcome: "ok",
        });
        if (i < 300) {
          audit.log({
            action: "stress_op",
            project_id: "stress_proj",
            git_sha: `sha_${i}`,
            status: "ok",
            summary: `entry_${i}`,
          });
        }
        lats.push(performance.now() - s);
      }
      const chain = audit.verifyChain();
      const dur = performance.now() - pStart;
      phases.push(
        summarize(
          "events_and_audit_hash_chain",
          lats,
          dur,
          chain.valid && chain.count === 300,
          `audit_valid=${chain.valid} count=${chain.count}`,
        ),
      );
    }

    // Phase 5: CodeGraph AST indexing on 60 generated TS modules + 60 impact queries
    {
      const srcDir = path.join(tmp, "src");
      fs.mkdirSync(srcDir, { recursive: true });
      for (let i = 0; i < 60; i++) {
        const imp = i > 0 ? `import { fn${i - 1} } from "./m${i - 1}.js";\n` : "";
        const body = i > 0 ? `export function fn${i}() { return fn${i - 1}() + 1; }\n` : `export function fn0() { return 1; }\n`;
        fs.writeFileSync(path.join(srcDir, `m${i}.ts`), imp + body, "utf8");
      }
      const cg = new CodeGraphAdapter(tmp);
      const lats: number[] = [];
      const pStart = performance.now();
      const idxStart = performance.now();
      cg.buildIndex("stress_sha");
      const idxMs = performance.now() - idxStart;
      let depTotal = 0;
      for (let i = 0; i < 60; i++) {
        const s = performance.now();
        const imp = cg.analyzeImpact({ targets: [`src/m${i}.ts`], depth: 3, currentGitSha: "stress_sha" });
        depTotal += imp.direct_dependents.length + imp.transitive_dependents.length;
        lats.push(performance.now() - s);
      }
      const dur = performance.now() - pStart;
      phases.push(
        summarize(
          "codegraph_ast_60_modules",
          lats,
          dur,
          depTotal > 0,
          `engine=${cg.getAstEngine()} index_ms=${idxMs.toFixed(1)} deps_sum=${depTotal}`,
        ),
      );
    }

    // Phase 6: 100 SHA-256 guarded atomic writes + stale-hash rejections
    {
      const guard = new ScopeGuard(tmp, [".env"]);
      const myPi = new MyPiAdapter(guard);
      const lats: number[] = [];
      const pStart = performance.now();
      let prevSha = myPi.safeWrite({
        path: "src/hot.ts",
        content: "export const v = 0;\n",
        create_only: true,
      }).new_sha256;
      let staleRejected = 0;
      for (let i = 1; i <= 100; i++) {
        const s = performance.now();
        if (i % 5 === 0) {
          try {
            myPi.safeWrite({ path: "src/hot.ts", content: `bad ${i}`, expected_sha256: "deadbeef" });
          } catch {
            staleRejected += 1;
          }
        } else {
          prevSha = myPi.safeWrite({
            path: "src/hot.ts",
            content: `export const v = ${i};\n`,
            expected_sha256: prevSha,
          }).new_sha256;
        }
        lats.push(performance.now() - s);
      }
      const dur = performance.now() - pStart;
      phases.push(
        summarize(
          "mypi_guarded_writes",
          lats,
          dur,
          staleRejected === 20,
          `stale_rejected=${staleRejected}/20`,
        ),
      );
    }

    store.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const mem = process.memoryUsage();
  const report: StressReport = {
    generated_at: new Date().toISOString(),
    node_version: process.version,
    total_duration_ms: Number((performance.now() - totalStart).toFixed(2)),
    peak_rss_mb: Number((mem.rss / 1_048_576).toFixed(2)),
    heap_used_mb: Number((mem.heapUsed / 1_048_576).toFixed(2)),
    all_passed: phases.every((p) => p.passed),
    phases,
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
