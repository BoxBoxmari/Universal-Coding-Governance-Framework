import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { parseTsWithAst, probeExternalEngines } from "../adapters/ts-ast-engine.js";
import { runDeterministicBenchmark } from "../ops/benchmark.js";
import { generateSbomAndLicenseAudit } from "../ops/release-tools.js";

test("parseTsWithAst extracts AST imports, symbols, and syntax diagnostics", () => {
  const valid = parseTsWithAst(
    "sample.ts",
    `import { x } from "./dep.js";\nexport interface Foo { a: number; }\nexport function bar(n: number) { return n + x; }\nexport const baz = 42;\n`,
  );
  assert.ok(valid);
  assert.equal(valid.engine, "typescript-compiler-api");
  assert.deepEqual(valid.imports, ["./dep.js"]);
  assert.deepEqual(
    valid.symbols.map((s) => s.name),
    ["Foo", "bar", "baz"],
  );
  assert.equal(valid.diagnostics.length, 0);

  const broken = parseTsWithAst("broken.ts", "export function oops( { return 1; ");
  assert.ok(broken);
  assert.ok(broken.diagnostics.length > 0);

  const probe = probeExternalEngines();
  assert.equal(probe.ast_engine, "typescript-compiler-api");
  assert.ok(probe.typescript_version);
});

test("generateSbomAndLicenseAudit produces CycloneDX 1.5 JSON and license report", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-sbom-"));
  try {
    const res = generateSbomAndLicenseAudit(process.cwd(), tmp);
    assert.ok(fs.existsSync(path.join(tmp, "sbom.cdx.json")));
    assert.ok(fs.existsSync(path.join(tmp, "license-audit.json")));
    assert.ok(res.report.total_packages > 0);
    const cdx = JSON.parse(fs.readFileSync(path.join(tmp, "sbom.cdx.json"), "utf8")) as {
      bomFormat: string;
      specVersion: string;
      components: unknown[];
    };
    assert.equal(cdx.bomFormat, "CycloneDX");
    assert.equal(cdx.specVersion, "1.5");
    assert.equal(cdx.components.length, res.report.total_packages);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("runDeterministicBenchmark runs 10-task local harness and reports honest scope", () => {
  const { report } = runDeterministicBenchmark();
  assert.equal(report.task_count, 10);
  assert.equal(report.treatment_pass_rate, 1);
  assert.equal(report.external_host_runs, "NOT_EXECUTED_REQUIRES_HOST_ACCOUNT");
  assert.equal(report.baseline_status, "NOT_MEASURED");
  assert.ok(report.p95_latency_ms >= report.p50_latency_ms);
});
