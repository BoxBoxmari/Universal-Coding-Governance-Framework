import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { CodeGraphAdapter } from "../adapters/codegraph-adapter.js";
import { KnownsAdapter } from "../adapters/knowns-adapter.js";
import { detectHostHooks, installHostHooks } from "../kernel/host-hooks.js";
import { MemoryStore } from "../memory/memory-store.js";

test("CodeGraphAdapter extracts multi-language symbols and graph neighbors", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-cg2-"));
  try {
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src/a.ts"), "export function alpha() { return 1; }\n", "utf8");
    fs.writeFileSync(
      path.join(tmp, "src/b.ts"),
      "import { alpha } from './a.js';\nexport const beta = () => alpha();\n",
      "utf8",
    );
    fs.writeFileSync(path.join(tmp, "src/mod.py"), "class Worker:\n    pass\ndef run_job():\n    return 1\n", "utf8");
    fs.writeFileSync(path.join(tmp, "src/lib.go"), "type Store struct{}\nfunc OpenStore() {}\n", "utf8");
    fs.writeFileSync(path.join(tmp, "src/core.rs"), "pub struct Engine {}\npub fn start() {}\n", "utf8");

    const cg = new CodeGraphAdapter(tmp);
    const pySyms = cg.getSymbols("src/mod.py", "s1").map((s) => s.name);
    assert.deepEqual(pySyms, ["Worker", "run_job"]);
    const goSyms = cg.getSymbols("src/lib.go", "s1").map((s) => s.name);
    assert.deepEqual(goSyms, ["Store", "OpenStore"]);
    const rsSyms = cg.getSymbols("src/core.rs", "s1").map((s) => s.name);
    assert.deepEqual(rsSyms, ["Engine", "start"]);

    const refs = cg.findSymbolReferences("alpha", "s1");
    assert.equal(refs.length, 3);

    const neighbors = cg.getGraphNeighbors(["src/a.ts"], 1, "s1");
    assert.deepEqual(neighbors, ["src/a.ts", "src/b.ts"]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("MemoryStore supports neural-memory synapses, Hebbian learning, spreading activation, Ebbinghaus decay, and deleteByScope", () => {
  const store = new MemoryStore(":memory:");
  try {
    const m1 = store.addMemory({
      project_id: "p1",
      scope: "project",
      kind: "failure_sig",
      entity_key: "bug.a",
      content: "Timeout on Windows spawn",
      source_ref: "issue_1",
      git_sha: "g1",
      files: ["src/a.ts"],
    });
    const m2 = store.addMemory({
      project_id: "p1",
      scope: "project",
      kind: "lesson",
      entity_key: "fix.a",
      content: "Always set windowsHide: true",
      source_ref: "pr_2",
      git_sha: "g2",
      files: ["src/b.ts"],
    });
    const m3 = store.addMemory({
      project_id: "p1",
      scope: "session",
      kind: "lesson",
      entity_key: "temp.note",
      content: "Scratch note for current session",
      source_ref: "chat",
      git_sha: "g2",
    });

    // Link & Hebbian reinforce
    const s1 = store.linkSynapse({
      project_id: "p1",
      src_memory_id: m1.id,
      dst_memory_id: m2.id,
      synapse_type: "fixes",
      weight: 0.6,
    });
    assert.equal(s1.reinforced, false);
    const s2 = store.linkSynapse({
      project_id: "p1",
      src_memory_id: m1.id,
      dst_memory_id: m2.id,
      synapse_type: "fixes",
    });
    assert.equal(s2.reinforced, true);
    assert.ok(s2.weight > 0.6);

    // Spreading activation
    const assoc = store.recallAssociative({
      project_id: "p1",
      seed_ids: [m1.id],
      max_hops: 2,
    });
    assert.equal(assoc.length, 1);
    assert.equal(assoc[0]!.id, m2.id);
    assert.equal(assoc[0]!.via_synapse, "fixes");

    // Graph-hop neighbor boosting inside RRF
    const rrf = store.recallRRF({
      project_id: "p1",
      neighbor_files: ["src/b.ts"],
    });
    assert.ok(rrf.length >= 2);
    assert.equal(rrf[0]!.id, m2.id);

    // Delete by scope
    const deletedCount = store.deleteByScope("p1", "session");
    assert.equal(deletedCount, 1);
    assert.equal(
      store.recallRRF({ project_id: "p1", scope: "session" }).length,
      0,
    );

    // Ebbinghaus decay far in the future prunes synapse
    const decay = store.applyEbbinghausDecay({
      project_id: "p1",
      half_life_days: 30,
      min_weight: 0.05,
      now_iso: "2030-01-01T00:00:00.000Z",
    });
    assert.equal(decay.pruned, 1);
    assert.equal(store.getStats("p1").synapses, 0);
    assert.equal(m3.deduplicated, false);
  } finally {
    store.close();
  }
});

test("KnownsAdapter writes Markdown items and compiles synchronized host rules", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-knowns-"));
  try {
    const knowns = new KnownsAdapter(tmp);
    const created = knowns.writeItem({
      kind: "decision",
      id: "decision_test",
      title: "Use strict TypeScript",
      entity_key: "lang.ts",
      body: "Always enable strict mode.",
    });
    assert.ok(fs.existsSync(created.absPath));

    const written = knowns.compileRules();
    assert.equal(written.length, 4);
    for (const rel of written) {
      const text = fs.readFileSync(path.join(tmp, rel), "utf8");
      assert.match(text, /decision_test/);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Native host pre-tool guard blocks .env and path traversal and allows workspace writes", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-hooks-"));
  try {
    const installed = installHostHooks(tmp, "all");
    const status = detectHostHooks(tmp);
    assert.equal(status.guard_script, true);
    assert.equal(status.claude_hook, true);
    assert.equal(status.codex_hook, true);

    const script = path.join(tmp, installed.script_path);
    const runGuard = (payload: unknown): number => {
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

    assert.equal(runGuard({ tool_input: { file_path: ".env" } }), 2);
    assert.equal(runGuard({ tool_input: { file_path: "../outside.txt" } }), 2);
    assert.equal(runGuard({ tool_input: { file_path: "src/index.ts" } }), 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
