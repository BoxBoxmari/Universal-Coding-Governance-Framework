import assert from "node:assert/strict";
import dns from "node:dns";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { MemoryStore } from "../memory/memory-store.js";
import { ScopeGuard } from "../kernel/scope-guard.js";
import { MyPiAdapter } from "../adapters/my-pi-adapter.js";
import { CodeGraphAdapter } from "../adapters/codegraph-adapter.js";

test("Core UCGF runtime performs zero outbound network requests (fetch, http, https, net, dns)", () => {
  const originalFetch = globalThis.fetch;
  const originalHttpReq = http.request;
  const originalHttpsReq = https.request;
  const originalNetConnect = net.Socket.prototype.connect;
  const originalDnsLookup = dns.lookup;
  let networkAttempts = 0;

  const block = (surface: string) => () => {
    networkAttempts += 1;
    throw new Error(`OFFLINE_VIOLATION: outbound ${surface} attempted`);
  };

  globalThis.fetch = block("fetch") as unknown as typeof fetch;
  http.request = block("http.request") as unknown as typeof http.request;
  https.request = block("https.request") as unknown as typeof https.request;
  net.Socket.prototype.connect = block("net.connect") as unknown as typeof net.Socket.prototype.connect;
  dns.lookup = block("dns.lookup") as unknown as typeof dns.lookup;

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
    http.request = originalHttpReq;
    https.request = originalHttpsReq;
    net.Socket.prototype.connect = originalNetConnect;
    dns.lookup = originalDnsLookup;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
