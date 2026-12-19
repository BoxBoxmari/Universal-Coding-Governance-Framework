import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { CodeGraphAdapter } from "../adapters/codegraph-adapter.js";
import { MyPiAdapter, PreconditionError, sha256Hex } from "../adapters/my-pi-adapter.js";
import { ScopeGuard } from "../kernel/scope-guard.js";

test("MyPiAdapter enforces SHA-256 precondition on overwrite", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-mypi-"));
  try {
    const guard = new ScopeGuard(tmp, [".env"]);
    const adapter = new MyPiAdapter(guard);

    const created = adapter.safeWrite({
      path: "a.txt",
      content: "hello",
      create_only: true,
    });
    assert.equal(created.new_sha256, sha256Hex("hello"));

    // Missing precondition -> blocked
    assert.throws(
      () => adapter.safeWrite({ path: "a.txt", content: "world" }),
      (err: unknown) => err instanceof PreconditionError && err.code === "MISSING_SHA256_PRECONDITION",
    );

    // Wrong hash -> blocked
    assert.throws(
      () =>
        adapter.safeWrite({
          path: "a.txt",
          content: "world",
          expected_sha256: "0000",
        }),
      (err: unknown) => err instanceof PreconditionError && err.code === "SHA256_PRECONDITION_FAILED",
    );

    // Correct hash -> succeeds
    const updated = adapter.safeWrite({
      path: "a.txt",
      content: "world",
      expected_sha256: created.new_sha256,
    });
    assert.equal(updated.new_sha256, sha256Hex("world"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("CodeGraphAdapter computes direct and transitive dependents", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-cg-"));
  try {
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src/core.ts"), "export const x = 1;\n", "utf8");
    fs.writeFileSync(
      path.join(tmp, "src/service.ts"),
      "import { x } from './core.js';\nexport const y = x + 1;\n",
      "utf8",
    );
    fs.writeFileSync(
      path.join(tmp, "src/service.test.ts"),
      "import { y } from './service.js';\nconsole.log(y);\n",
      "utf8",
    );

    const cg = new CodeGraphAdapter(tmp);
    const impact = cg.analyzeImpact({
      targets: ["src/core.ts"],
      depth: 2,
      currentGitSha: "sha1",
    });
    assert.deepEqual(impact.direct_dependents, ["src/service.ts"]);
    assert.deepEqual(impact.transitive_dependents, ["src/service.test.ts"]);
    assert.deepEqual(impact.affected_tests, ["src/service.test.ts"]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
