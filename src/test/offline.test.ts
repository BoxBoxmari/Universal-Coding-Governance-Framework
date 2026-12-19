import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { MemoryStore } from "../memory/memory-store.js";
import { ScopeGuard } from "../kernel/scope-guard.js";
import { MyPiAdapter } from "../adapters/my-pi-adapter.js";
import { CodeGraphAdapter } from "../adapters/codegraph-adapter.js";

test("Core UCGF runtime performs zero outbound network requests", () => {
  const originalFetch = globalThis.fetch;
  let networkAttempts = 0;
  globalThis.fetch = (async () => {
    networkAttempts += 1;
    throw new Error("OFFLINE_VIOLATION: outbound fetch attempted");
  }) as typeof fetch;

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-offline-"));
  try {
    const guard = new ScopeGuard(tmp, [".env"]);
    const myPi = new MyPiAdapter(guard);
    myPi.safeWrite({ path: "src/app.ts", content: "export const ok = true;\n", create_only: true });

    const cg = new CodeGraphAdapter(tmp);
    cg.analyzeImpact({ targets: ["src/app.ts"], currentGitSha: "offline1" });

    const store = new MemoryStore(path.join(tmp, ".ucgf", "ucgf.db"));
    store.addMemory({
      project_id: "proj_off",
      scope: "project",
      kind: "decision",
      entity_key: "privacy.mode",
      content: "Strict offline only",
      source_ref: "policy",
      git_sha: "offline1",
    });
    const hits = store.recallRRF({ project_id: "proj_off", query: "offline" });
    assert.equal(hits.length, 1);
    store.close();

    assert.equal(networkAttempts, 0);
  } finally {
    globalThis.fetch = originalFetch;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
