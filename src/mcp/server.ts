import { randomUUID } from "node:crypto";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createEnvelope } from "../contracts/envelope.js";
import {
  ContextBriefInputSchema,
  ImpactCheckInputSchema,
  MemoryRecallInputSchema,
  MemoryRecordInputSchema,
  SafeWriteInputSchema,
  VerifyGateInputSchema,
} from "../contracts/tools.js";
import { CodeGraphAdapter } from "../adapters/codegraph-adapter.js";
import { getDiffSha256, getGitSha, getPolicySha256, getProjectId, redactSecrets } from "../adapters/git-utils.js";
import { KnownsAdapter } from "../adapters/knowns-adapter.js";
import { MyPiAdapter } from "../adapters/my-pi-adapter.js";
import { AuditLogger } from "../kernel/audit-logger.js";
import { localEnforcementFor } from "../kernel/trust-boundary.js";
import { loadPolicy } from "../kernel/policy-loader.js";
import { classifyFiles } from "../kernel/risk-classifier.js";
import { ScopeGuard } from "../kernel/scope-guard.js";
import { MemoryStore } from "../memory/memory-store.js";
import { runVerifyGate } from "../verifier/verify-gate.js";

function toTextResult(payload: unknown) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(payload, null, 2) }],
  };
}

/**
 * POST-003-C fail-closed guard: every authorization/verification decision in this
 * MCP process must run against the SAME policy revision whose content hash is
 * bound into the evidence digest (getDiffSha256 reads policy.json from disk).
 * If the policy file changed after server start, refuse instead of mixing a
 * stale in-memory policy with fresh disk-based evidence.
 */
function assertPolicyFresh(workspaceRoot: string, loadedPolicySha: string): void {
  const current = getPolicySha256(workspaceRoot);
  if (current !== loadedPolicySha) {
    throw Object.assign(
      new Error(
        `Policy changed on disk since server start (loaded ${loadedPolicySha}, current ${current}). Restart the MCP server to reload the policy (fail-closed).`,
      ),
      { code: "POLICY_CHANGED_REQUIRES_RESTART" },
    );
  }
}

export function createUcgfServer(workspaceRootInput?: string): {
  server: McpServer;
  memory: MemoryStore;
} {
  const workspaceRoot = path.resolve(
    workspaceRootInput ?? process.env.UCGF_WORKSPACE ?? process.cwd(),
  );
  const policy = loadPolicy(workspaceRoot);
  // Pin the policy revision this server instance runs under so evidence, risk
  // classification and write gates all use the same policy content hash.
  const policyShaAtStartup = getPolicySha256(workspaceRoot);
  const projectId = getProjectId(workspaceRoot);
  const runId = `run_${randomUUID()}`;
  const agentId = process.env.UCGF_AGENT_ID ?? "mcp-client";

  const scopeGuard = new ScopeGuard(workspaceRoot, policy.sensitive_paths);
  const audit = new AuditLogger(workspaceRoot);
  const memory = new MemoryStore(path.join(workspaceRoot, ".ucgf", "ucgf.db"));
  const myPi = new MyPiAdapter(scopeGuard);
  const codeGraph = new CodeGraphAdapter(workspaceRoot);
  const knowns = new KnownsAdapter(workspaceRoot);

  const server = new McpServer({
    name: "ucgf",
    version: "1.0.0",
  });

  // Tool 1: ucgf_context_brief
  server.tool(
    "ucgf_context_brief",
    "Return token-budgeted project context: active decisions, matching failure signatures, entity_keys, and last verified state.",
    ContextBriefInputSchema.shape,
    async (args) => {
      const gitSha = getGitSha(workspaceRoot);
      const budget = args.budget_tokens ?? policy.token_budget_default;
      const pack = memory.buildContextPack({
        project_id: projectId,
        query: args.query,
        target_files: args.target_files,
        budget_tokens: budget,
      });
      const lastState = memory.recallLastVerifiedState(projectId, args.task_id);
      // POST-003: a recalled "ok" verify is only currently valid if it matches the
      // current Git revision AND the current workspace/policy snapshot digest. The
      // digest already binds .ucgf/policy.json content, so a policy or workspace
      // change invalidates the previous READY claim at the MCP surface agents read.
      const currentSha = gitSha ?? "NO_GIT";
      const currentDiffSha256 = getDiffSha256(workspaceRoot);
      const lastStateCurrentlyValid = Boolean(
        lastState &&
          lastState.outcome === "ok" &&
          (lastState.git_sha ?? "NO_GIT") === currentSha &&
          lastState.diff_sha256 === currentDiffSha256,
      );
      const recentEvents = memory.listEvents(projectId, { task_id: args.task_id, limit: 5 });
      const symbolOverview: Record<string, unknown> = {};
      if (args.target_files?.length) {
        codeGraph.batch(gitSha, () => {
          for (const f of args.target_files ?? []) {
            symbolOverview[f] = codeGraph.getSymbols(f, gitSha);
          }
        });
      }
      const tasks = knowns.isAvailable() ? knowns.listItems("task") : [];
      const activeTask = args.task_id
        ? tasks.find((t) => t.id === args.task_id) ?? null
        : null;

      memory.recordEvent({
        run_id: runId,
        agent_id: agentId,
        project_id: projectId,
        task_id: args.task_id,
        git_sha: gitSha ?? "NO_GIT",
        tool_name: "ucgf_context_brief",
        files: args.target_files,
        outcome: "ok",
      });

      return toTextResult(
        createEnvelope({
          project_id: projectId,
          git_sha: gitSha,
          status: knowns.isAvailable() ? "ok" : "degraded",
          sources: knowns.isAvailable() ? ["sqlite:memories", "knowns:tasks", "codegraph:symbols"] : ["sqlite:memories"],
          data: {
            task: activeTask,
            active_decisions: pack.active_decisions,
            matching_failures: pack.matching_failures,
            entity_keys: pack.entity_keys,
            symbol_overview: symbolOverview,
            last_verified_state: lastState,
            last_verified_state_currently_valid: lastStateCurrentlyValid,
            recent_events: recentEvents,
            token_estimate: pack.token_estimate,
          },
        }),
      );
    },
  );

  // Tool 2: ucgf_impact_check
  server.tool(
    "ucgf_impact_check",
    "Analyze dependency graph impact and risk profile for target files before editing.",
    ImpactCheckInputSchema.shape,
    async (args) => {
      const gitSha = getGitSha(workspaceRoot);
      try {
        assertPolicyFresh(workspaceRoot, policyShaAtStartup);
      } catch (err) {
        const e = err as { code?: string; message?: string };
        memory.recordEvent({
          run_id: runId,
          agent_id: agentId,
          project_id: projectId,
          git_sha: gitSha ?? "NO_GIT",
          tool_name: "ucgf_impact_check",
          files: args.targets,
          error_sig: e.code ?? "POLICY_DRIFT",
          outcome: "blocked",
        });
        audit.log({
          action: "ucgf_impact_check",
          project_id: projectId,
          git_sha: gitSha,
          status: "blocked",
          summary: `${args.targets.join(",")}: ${e.code ?? "POLICY_DRIFT"}`,
        });
        return toTextResult(
          createEnvelope({
            project_id: projectId,
            git_sha: gitSha,
            status: "blocked",
            error_code: e.code ?? "POLICY_DRIFT",
            data: { message: e.message ?? String(err) },
          }),
        );
      }
      const { impact, lspDiagnostics } = codeGraph.batch(gitSha, () => {
        const impactRes = codeGraph.analyzeImpact({
          targets: args.targets,
          depth: args.depth,
          currentGitSha: gitSha,
        });
        const diags = args.targets.flatMap((t) => codeGraph.getDiagnostics(t, gitSha));
        return { impact: impactRes, lspDiagnostics: diags };
      });
      const allFiles = [...args.targets, ...impact.direct_dependents];
      const riskProfile = classifyFiles(allFiles, policy);

      memory.recordEvent({
        run_id: runId,
        agent_id: agentId,
        project_id: projectId,
        git_sha: gitSha ?? "NO_GIT",
        tool_name: "ucgf_impact_check",
        files: args.targets,
        outcome: "ok",
      });

      return toTextResult(
        createEnvelope({
          project_id: projectId,
          git_sha: gitSha,
          status: "ok",
          freshness: { index_sha: impact.index_sha, stale: impact.stale },
          sources: [`codegraph:${codeGraph.getAstEngine()}`],
          data: {
            risk_profile: riskProfile,
            ast_engine: codeGraph.getAstEngine(),
            // `parseDiagnostics` is a private TS API and only reports syntax
            // diagnostics; label the payload honestly (issue #14).
            diagnostics_kind: "syntax_only",
            direct_dependents: impact.direct_dependents,
            transitive_dependents: impact.transitive_dependents,
            affected_tests: impact.affected_tests,
            symbols: impact.symbols,
            lsp_diagnostics: lspDiagnostics,
          },
        }),
      );
    },
  );

  // Tool 3: ucgf_safe_write
  server.tool(
    "ucgf_safe_write",
    "Perform an atomic, SHA-256 guarded file write inside the authorized workspace root with pre-write risk & governance checks.",
    SafeWriteInputSchema.shape,
    async (args) => {
      const gitSha = getGitSha(workspaceRoot);
      try {
        // POST-003-C: fail closed if the policy changed since server start — the
        // write gate, scope guard and risk classification must match the policy
        // revision whose hash is bound into the evidence digest.
        assertPolicyFresh(workspaceRoot, policyShaAtStartup);
        // Compute canonical path & risk profile BEFORE mutating the filesystem
        const { relPath } = scopeGuard.assertSafePath(args.path);
        // The policy file defines the rules and the commands the verify gate runs.
        // An MCP client must never be able to rewrite it, regardless of task state.
        if (relPath.toLowerCase() === ".ucgf/policy.json") {
          throw Object.assign(
            new Error(`Writes to ${relPath} are forbidden through ucgf_safe_write; edit the policy out-of-band and restart the server.`),
            { code: "POLICY_WRITE_FORBIDDEN" },
          );
        }
        const riskProfile = classifyFiles([relPath], policy);

        // Governance precondition (POST-001 + issue #1): HIGH_RISK / CRITICAL writes
        // require BOTH a validated task approval AND a revision-bound impact_check
        // whose recorded target list contains this exact path. An agent can call
        // impact_check itself, so impact alone is analysis, not authorization.
        if (riskProfile === "HIGH_RISK" || riskProfile === "CRITICAL") {
          const currentSha = gitSha ?? "NO_GIT";
          // issue #2: only an explicitly approved task unlocks the gate. A
          // missing status defaults to `draft`; `active`/`in_progress` are not approvals.
          const allowedTaskStatuses = new Set(["approved"]);
          const taskValid =
            Boolean(args.task_id) &&
            knowns.isAvailable() &&
            knowns
              .listItems("task")
              .some((t) => t.id === args.task_id && allowedTaskStatuses.has(t.status ?? ""));

          const normalizeTarget = (p: string) => {
            const normalized = p
              .replace(/\\/g, "/")
              .replace(/^\.\//, "")
              .replace(/\/+$/, "");
            // Match platform path-case semantics: Windows/macOS default case-
            // insensitive, Linux exact. Avoids both cross-case bypass on Linux
            // and false denials on case-insensitive filesystems.
            return process.platform === "win32" || process.platform === "darwin"
              ? normalized.toLowerCase()
              : normalized;
          };
          const impactCoversPath = (filesJson: string): boolean => {
            try {
              const parsed: unknown = JSON.parse(filesJson);
              if (!Array.isArray(parsed)) return false;
              return parsed.some(
                (f) => typeof f === "string" && normalizeTarget(f) === normalizeTarget(relPath),
              );
            } catch {
              return false;
            }
          };
          const priorImpactValid = memory
            .listEvents(projectId, { tool_name: "ucgf_impact_check", limit: 25 })
            .some(
              (e) =>
                e.outcome === "ok" &&
                e.git_sha === currentSha &&
                impactCoversPath(e.files_json),
            );

          if (riskProfile === "CRITICAL" && !(taskValid && priorImpactValid)) {
            throw Object.assign(
              new Error(
                `Governance precondition failed for CRITICAL file ${relPath}: requires both an explicitly approved task_id in .knowns/tasks/ AND a revision-bound ucgf_impact_check for ${currentSha}.`,
              ),
              { code: "GOVERNANCE_PRECONDITION_FAILED" },
            );
          }

          if (riskProfile === "HIGH_RISK" && !(taskValid && priorImpactValid)) {
            throw Object.assign(
              new Error(
                `Governance precondition failed for HIGH_RISK file ${relPath}: requires both an explicitly approved task_id in .knowns/tasks/ AND a revision-bound ucgf_impact_check for ${currentSha}.`,
              ),
              { code: "GOVERNANCE_PRECONDITION_FAILED" },
            );
          }
        }

        const res = myPi.safeWrite({
          path: args.path,
          content: args.content,
          expected_sha256: args.expected_sha256,
          create_only: args.create_only,
        });
        audit.log({
          action: "ucgf_safe_write",
          project_id: projectId,
          git_sha: gitSha,
          status: "ok",
          summary: `${res.written_path} (${res.bytes_written} bytes, ${riskProfile})`,
        });
        memory.recordEvent({
          run_id: runId,
          agent_id: agentId,
          project_id: projectId,
          task_id: args.task_id,
          git_sha: gitSha ?? "NO_GIT",
          tool_name: "ucgf_safe_write",
          files: [res.written_path],
          outcome: "ok",
        });

        return toTextResult(
          createEnvelope({
            project_id: projectId,
            git_sha: gitSha,
            status: "ok",
            sources: ["my-pi:guarded-write"],
            data: { ...res, risk_profile: riskProfile, enforcement: localEnforcementFor(riskProfile) },
          }),
        );
      } catch (err: unknown) {
        const e = err as { code?: string; message?: string };
        audit.log({
          action: "ucgf_safe_write",
          project_id: projectId,
          git_sha: gitSha,
          status: "blocked",
          summary: `${args.path}: ${e.code ?? "WRITE_BLOCKED"}`,
        });
        return toTextResult(
          createEnvelope({
            project_id: projectId,
            git_sha: gitSha,
            status: "blocked",
            error_code: e.code ?? "WRITE_BLOCKED",
            data: { message: e.message ?? String(err) },
          }),
        );
      }
    },
  );

  // Tool 4: ucgf_verify_gate
  server.tool(
    "ucgf_verify_gate",
    "Run policy-allowed verification checks and produce a diff-bound READY/BLOCKED/INCOMPLETE/ESCALATE verdict.",
    VerifyGateInputSchema.shape,
    async (args) => {
      const gitSha = getGitSha(workspaceRoot);
      try {
        assertPolicyFresh(workspaceRoot, policyShaAtStartup);
      } catch (err) {
        const e = err as { code?: string; message?: string };
        memory.recordEvent({
          run_id: runId,
          agent_id: agentId,
          project_id: projectId,
          task_id: args.task_id,
          git_sha: gitSha ?? "NO_GIT",
          tool_name: "ucgf_verify_gate",
          error_sig: e.code ?? "POLICY_DRIFT",
          outcome: "blocked",
        });
        audit.log({
          action: "ucgf_verify_gate",
          project_id: projectId,
          git_sha: gitSha,
          status: "blocked",
          summary: `policy drift: ${e.code ?? "POLICY_DRIFT"}`,
        });
        return toTextResult(
          createEnvelope({
            project_id: projectId,
            git_sha: gitSha,
            status: "blocked",
            error_code: e.code ?? "POLICY_DRIFT",
            data: { message: e.message ?? String(err) },
          }),
        );
      }
      const res = runVerifyGate({
        workspaceRoot,
        policy,
        requestedProfile: args.risk_profile,
        requestedChecks: args.checks,
        expectedPolicySha: policyShaAtStartup,
      });

      const outcome =
        res.verdict === "READY"
          ? "ok"
          : res.verdict === "BLOCKED"
            ? "blocked"
            : "incomplete";

      memory.recordEvent({
        run_id: runId,
        agent_id: agentId,
        project_id: projectId,
        task_id: args.task_id,
        git_sha: gitSha ?? "NO_GIT",
        tool_name: "ucgf_verify_gate",
        diff_sha256: res.diff_sha256_after,
        outcome,
      });
      audit.log({
        action: "ucgf_verify_gate",
        project_id: projectId,
        git_sha: gitSha,
        status: res.verdict,
        summary: `${res.evidence_id} profile=${res.risk_profile}`,
      });

      return toTextResult(
        createEnvelope({
          project_id: projectId,
          git_sha: gitSha,
          status: res.verdict === "READY" ? "ok" : "blocked",
          evidence_refs: [res.evidence_id],
          sources: [res.evidence_path],
          data: res,
        }),
      );
    },
  );

  // Tool 5: ucgf_memory_recall
  server.tool(
    "ucgf_memory_recall",
    "Recall decisions, failure signatures, history, execution events, or associative neural-memory neighbors using deterministic RRF (FTS5 + CodeGraph neighbors + recency) or spreading activation.",
    MemoryRecallInputSchema.shape,
    async (args) => {
      const gitSha = getGitSha(workspaceRoot);
      const mode = args.mode ?? "rrf";

      if (mode === "history") {
        if (!args.memory_id) {
          return toTextResult(
            createEnvelope({
              project_id: projectId,
              git_sha: gitSha,
              status: "error",
              error_code: "MISSING_MEMORY_ID",
              data: { message: "memory_id is required for mode=history" },
            }),
          );
        }
        const history = memory.getHistory(projectId, args.memory_id);
        return toTextResult(
          createEnvelope({
            project_id: projectId,
            git_sha: gitSha,
            status: "ok",
            sources: ["sqlite:memory_history"],
            data: { items: history, ranking_method: "chronological_history" },
          }),
        );
      }

      if (mode === "events") {
        const events = memory.listEvents(projectId, {
          task_id: args.task_id,
          limit: args.limit,
        });
        return toTextResult(
          createEnvelope({
            project_id: projectId,
            git_sha: gitSha,
            status: "ok",
            sources: ["sqlite:execution_events"],
            data: { items: events, ranking_method: "chronological_events" },
          }),
        );
      }

      if (mode === "associative") {
        const seeds = args.seed_ids ?? (args.memory_id ? [args.memory_id] : []);
        const items = memory.recallAssociative({
          project_id: projectId,
          seed_ids: seeds,
          max_hops: args.max_hops,
          limit: args.limit,
        });
        return toTextResult(
          createEnvelope({
            project_id: projectId,
            git_sha: gitSha,
            status: "ok",
            sources: ["sqlite:synapses"],
            data: { items, ranking_method: "spreading_activation" },
          }),
        );
      }

      const neighborFiles = args.file_path
        ? codeGraph.getGraphNeighbors([args.file_path], 1, gitSha)
        : undefined;

      const items = memory.recallRRF({
        project_id: projectId,
        query: args.query,
        scope: args.scope,
        entity_key: args.entity_key,
        file_path: args.file_path,
        error_sig: args.error_sig,
        neighbor_files: neighborFiles,
        as_of: args.as_of,
        limit: args.limit,
      });
      return toTextResult(
        createEnvelope({
          project_id: projectId,
          git_sha: gitSha,
          status: "ok",
          sources: neighborFiles ? ["sqlite:memories_fts", "codegraph:neighbors"] : ["sqlite:memories_fts"],
          data: {
            items,
            ranking_method: "rrf_deterministic_with_graph_hop",
          },
        }),
      );
    },
  );

  // Tool 6: ucgf_memory_record
  server.tool(
    "ucgf_memory_record",
    "Add, update, invalidate, delete, delete_by_scope, or link_synapse (Hebbian neural-memory) with secret redaction, hash deduplication, history tracking, and entity_key supersession.",
    MemoryRecordInputSchema.shape,
    async (args) => {
      const gitSha = getGitSha(workspaceRoot) ?? "NO_GIT";

      if (args.action === "delete_by_scope") {
        const deleted = memory.deleteByScope(projectId, args.scope);
        return toTextResult(
          createEnvelope({
            project_id: projectId,
            git_sha: gitSha,
            status: "ok",
            sources: ["sqlite:memories"],
            data: { action_applied: "delete_by_scope", scope: args.scope, deleted },
          }),
        );
      }

      if (args.action === "link_synapse") {
        if (!args.src_memory_id || !args.dst_memory_id || !args.synapse_type) {
          return toTextResult(
            createEnvelope({
              project_id: projectId,
              git_sha: gitSha,
              status: "error",
              error_code: "MISSING_SYNAPSE_FIELDS",
              data: {
                message: "src_memory_id, dst_memory_id, and synapse_type are required for link_synapse",
              },
            }),
          );
        }
        const syn = memory.linkSynapse({
          project_id: projectId,
          src_memory_id: args.src_memory_id,
          dst_memory_id: args.dst_memory_id,
          synapse_type: args.synapse_type,
          weight: args.weight,
        });
        return toTextResult(
          createEnvelope({
            project_id: projectId,
            git_sha: gitSha,
            status: "ok",
            sources: ["sqlite:synapses"],
            data: { action_applied: "link_synapse", ...syn },
          }),
        );
      }

      if (args.action === "add") {
        if (!args.content) {
          return toTextResult(
            createEnvelope({
              project_id: projectId,
              git_sha: gitSha,
              status: "error",
              error_code: "MISSING_CONTENT",
              data: { message: "content is required for action=add" },
            }),
          );
        }
        const out = memory.addMemory({
          project_id: projectId,
          scope: args.scope,
          kind: args.kind,
          entity_key: args.entity_key,
          content: redactSecrets(args.content),
          source_ref: args.source_ref,
          git_sha: gitSha,
          files: args.files,
          error_sig: args.error_sig,
          valid_at: args.valid_at,
          reason: args.reason,
        });
        return toTextResult(
          createEnvelope({
            project_id: projectId,
            git_sha: gitSha,
            status: "ok",
            sources: ["sqlite:memories"],
            data: { ...out, action_applied: "add" },
          }),
        );
      }

      if (!args.id) {
        return toTextResult(
          createEnvelope({
            project_id: projectId,
            git_sha: gitSha,
            status: "error",
            error_code: "MISSING_ID",
            data: { message: `id is required for action=${args.action}` },
          }),
        );
      }

      let ok = false;
      if (args.action === "update" && args.content) {
        ok = memory.updateMemory({
          project_id: projectId,
          id: args.id,
          content: redactSecrets(args.content),
          reason: args.reason ?? "manual_update",
        });
      } else if (args.action === "invalidate") {
        ok = memory.invalidateMemory(projectId, args.id, args.reason ?? "manual_invalidate");
      } else if (args.action === "delete") {
        ok = memory.deleteMemory(projectId, args.id);
      }

      return toTextResult(
        createEnvelope({
          project_id: projectId,
          git_sha: gitSha,
          status: ok ? "ok" : "error",
          error_code: ok ? null : "MEMORY_NOT_FOUND",
          data: { id: args.id, action_applied: args.action, ok },
        }),
      );
    },
  );

  return { server, memory };
}

export async function startMcpServer(workspaceRootInput?: string): Promise<void> {
  const { server } = createUcgfServer(workspaceRootInput);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]).endsWith(path.join("mcp", "server.js"));
if (isEntrypoint) {
  startMcpServer().catch((err) => {
    console.error("[ucgf-mcp] fatal:", err);
    process.exit(1);
  });
}
