import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

test("MCP server over stdio exposes exactly 6 tools and executes end-to-end workflow", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ucgf-mcp-e2e-"));
  const serverEntry = path.resolve("dist/mcp/server.js");

  fs.mkdirSync(path.join(tmp, ".ucgf"), { recursive: true });
  fs.mkdirSync(path.join(tmp, ".knowns", "decisions"), { recursive: true });
  fs.writeFileSync(
    path.join(tmp, ".ucgf", "policy.json"),
    JSON.stringify({
      version: "1.0",
      workspace_root: ".",
      offline_only: true,
      token_budget_default: 2000,
      sensitive_paths: [".env", "*.key"],
      risk_rules: [{ profile: "STANDARD", patterns: ["**/*"] }],
      allowed_verify_commands: { ok_check: `node -e "process.exit(0)"` },
      required_checks_by_profile: {
        READ_ONLY: [],
        LOW_RISK: [],
        STANDARD: ["ok_check"],
        HIGH_RISK: ["ok_check"],
        CRITICAL: ["ok_check"],
      },
    }),
    "utf8",
  );

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [serverEntry],
    env: { ...process.env, UCGF_WORKSPACE: tmp, UCGF_AGENT_ID: "e2e-test-client" },
  });

  const client = new Client({ name: "ucgf-e2e", version: "1.0.0" });
  try {
    await client.connect(transport);

    const listed = await client.listTools();
    const names = listed.tools.map((t) => t.name).sort();
    assert.deepEqual(names, [
      "ucgf_context_brief",
      "ucgf_impact_check",
      "ucgf_memory_recall",
      "ucgf_memory_record",
      "ucgf_safe_write",
      "ucgf_verify_gate",
    ]);

    const parseEnvelope = (res: Awaited<ReturnType<typeof client.callTool>>) => {
      const content = res.content as Array<{ type: string; text: string }>;
      return JSON.parse(content[0]!.text) as {
        status: string;
        error_code: string | null;
        data: Record<string, unknown>;
      };
    };

    // 1. Safe write inside workspace
    const writeOk = parseEnvelope(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: { path: "src/hello.ts", content: "export const hi = 1;\n", create_only: true },
      }),
    );
    assert.equal(writeOk.status, "ok");

    // 2. Blocked path traversal
    const writeBlocked = parseEnvelope(
      await client.callTool({
        name: "ucgf_safe_write",
        arguments: { path: "../escape.txt", content: "nope", create_only: true },
      }),
    );
    assert.equal(writeBlocked.status, "blocked");
    assert.equal(writeBlocked.error_code, "PATH_TRAVERSAL_BLOCKED");

    // 3. Impact check
    const impact = parseEnvelope(
      await client.callTool({
        name: "ucgf_impact_check",
        arguments: { targets: ["src/hello.ts"] },
      }),
    );
    assert.equal(impact.status, "ok");

    // 4. Record & recall memory
    const rec = parseEnvelope(
      await client.callTool({
        name: "ucgf_memory_record",
        arguments: {
          action: "add",
          scope: "project",
          kind: "decision",
          entity_key: "mcp.test",
          content: "Stdio transport verified",
          source_ref: "e2e",
        },
      }),
    );
    assert.equal(rec.status, "ok");

    const recalled = parseEnvelope(
      await client.callTool({
        name: "ucgf_memory_recall",
        arguments: { query: "Stdio transport" },
      }),
    );
    assert.equal(recalled.status, "ok");
    assert.equal((recalled.data.items as unknown[]).length, 1);

    // 5. Context brief
    const brief = parseEnvelope(
      await client.callTool({
        name: "ucgf_context_brief",
        arguments: { query: "Stdio" },
      }),
    );
    assert.equal(brief.status, "ok");
    assert.equal((brief.data.active_decisions as unknown[]).length, 1);

    // 6. Verify gate
    const verify = parseEnvelope(
      await client.callTool({
        name: "ucgf_verify_gate",
        arguments: { risk_profile: "STANDARD" },
      }),
    );
    assert.equal(verify.status, "ok");
    assert.equal(verify.data.verdict, "READY");
  } finally {
    await client.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
