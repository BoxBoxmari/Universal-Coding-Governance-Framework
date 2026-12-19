import assert from "node:assert/strict";
import test from "node:test";
import { MemoryStore } from "../memory/memory-store.js";

test("MemoryStore supports dedup, history, bi-temporal supersession, as_of, and RRF", () => {
  const store = new MemoryStore(":memory:");
  try {
    // 1. Add decision v1
    const v1 = store.addMemory({
      project_id: "proj_a",
      scope: "project",
      kind: "decision",
      entity_key: "db.primary",
      content: "Use SQLite for local metadata",
      source_ref: "adr_001",
      git_sha: "sha1",
      valid_at: "2026-01-01T00:00:00.000Z",
    });
    assert.equal(v1.deduplicated, false);

    // 2. Duplicate content hash -> deduplicated
    const dup = store.addMemory({
      project_id: "proj_a",
      scope: "project",
      kind: "decision",
      entity_key: "db.primary",
      content: "  use   sqlite for local metadata  ",
      source_ref: "adr_001",
      git_sha: "sha1",
    });
    assert.equal(dup.deduplicated, true);
    assert.equal(dup.id, v1.id);

    // 3. New decision with same entity_key -> auto-supersedes v1
    const v2 = store.addMemory({
      project_id: "proj_a",
      scope: "project",
      kind: "decision",
      entity_key: "db.primary",
      content: "Use SQLite with WAL and FTS5 for local metadata",
      source_ref: "adr_002",
      git_sha: "sha2",
      valid_at: "2026-06-01T00:00:00.000Z",
    });
    assert.deepEqual(v2.superseded_ids, [v1.id]);

    // 4. History recorded
    const history = store.getHistory("proj_a", v1.id);
    assert.equal(history.length, 1);
    assert.match(history[0]!.reason, /superseded_by/);

    // 5. Point-in-time query (as_of)
    const past = store.recallRRF({
      project_id: "proj_a",
      entity_key: "db.primary",
      as_of: "2026-03-01T00:00:00.000Z",
    });
    assert.equal(past.length, 1);
    assert.equal(past[0]!.id, v1.id);

    const current = store.recallRRF({
      project_id: "proj_a",
      query: "WAL FTS5",
    });
    assert.equal(current.length, 1);
    assert.equal(current[0]!.id, v2.id);

    // 6. Cross-project isolation
    const otherProj = store.recallRRF({ project_id: "proj_b", query: "SQLite" });
    assert.equal(otherProj.length, 0);

    // 7. Failure signature matching + context pack token budget
    store.addMemory({
      project_id: "proj_a",
      scope: "project",
      kind: "failure_sig",
      entity_key: "build.windows",
      content: "Use forward slashes in glob regex",
      source_ref: "fix_001",
      git_sha: "sha3",
      files: ["src/kernel/scope-guard.ts"],
      error_sig: "ENOENT_WIN_PATH",
    });

    const pack = store.buildContextPack({
      project_id: "proj_a",
      target_files: ["src/kernel/scope-guard.ts"],
      budget_tokens: 500,
    });
    assert.equal(pack.active_decisions.length, 1);
    assert.equal(pack.matching_failures.length, 1);
    assert.ok(pack.token_estimate <= 500);
    assert.equal(store.integrityCheck(), true);
  } finally {
    store.close();
  }
});
