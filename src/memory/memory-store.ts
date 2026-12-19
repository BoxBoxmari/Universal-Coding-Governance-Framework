import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { MemoryKind, MemoryScope } from "../contracts/types.js";

const SCHEMA_SQL = `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS episodes (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  git_sha TEXT NOT NULL,
  kind TEXT NOT NULL,
  source_ref TEXT NOT NULL,
  occurred_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memories (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  kind TEXT NOT NULL,
  entity_key TEXT NOT NULL,
  content TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  error_sig TEXT,
  files_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'active',
  valid_at TEXT NOT NULL,
  invalid_at TEXT,
  superseded_by TEXT,
  source_episode_id TEXT NOT NULL REFERENCES episodes(id),
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_memories_scope ON memories(project_id, scope, status);
CREATE INDEX IF NOT EXISTS idx_memories_entity ON memories(project_id, entity_key, status);
CREATE INDEX IF NOT EXISTS idx_memories_hash ON memories(project_id, scope, content_hash);

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
  id UNINDEXED,
  project_id UNINDEXED,
  entity_key,
  content,
  error_sig,
  files_json
);

CREATE TABLE IF NOT EXISTS memory_history (
  id TEXT PRIMARY KEY,
  memory_id TEXT NOT NULL REFERENCES memories(id),
  prev_content TEXT,
  new_content TEXT,
  reason TEXT NOT NULL,
  changed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS edges (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  src_id TEXT NOT NULL,
  rel TEXT NOT NULL,
  dst_id TEXT NOT NULL,
  valid_at TEXT NOT NULL,
  invalid_at TEXT,
  expired_at TEXT,
  source_episode_id TEXT NOT NULL REFERENCES episodes(id)
);

CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(project_id, src_id, invalid_at);

CREATE TABLE IF NOT EXISTS execution_events (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  task_id TEXT,
  git_sha TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  files_json TEXT NOT NULL DEFAULT '[]',
  error_sig TEXT,
  diff_sha256 TEXT,
  outcome TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_run ON execution_events(project_id, run_id, created_at);
`;

export interface MemoryRecord {
  id: string;
  project_id: string;
  scope: MemoryScope;
  kind: MemoryKind;
  entity_key: string;
  content: string;
  content_hash: string;
  error_sig: string | null;
  files_json: string;
  status: "active" | "superseded" | "deleted";
  valid_at: string;
  invalid_at: string | null;
  superseded_by: string | null;
  source_episode_id: string;
  created_at: string;
}

export interface ExecutionEventRecord {
  id: string;
  run_id: string;
  agent_id: string;
  project_id: string;
  task_id: string | null;
  git_sha: string;
  tool_name: string;
  files_json: string;
  error_sig: string | null;
  diff_sha256: string | null;
  outcome: "ok" | "blocked" | "failed" | "incomplete";
  created_at: string;
}

function hashContent(content: string): string {
  const normalized = content.trim().replace(/\s+/g, " ").toLowerCase();
  return createHash("sha256").update(normalized).digest("hex");
}

function sanitizeFtsQuery(query: string): string {
  const tokens = query
    .replace(/[^\p{L}\p{N}_./-]+/gu, " ")
    .trim()
    .split(/\s+/)
    .filter((t) => t.length > 0)
    .slice(0, 12);
  if (tokens.length === 0) return "";
  return tokens.map((t) => `"${t.replace(/"/g, '""')}"`).join(" OR ");
}

function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

export class MemoryStore {
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec(SCHEMA_SQL);
  }

  public close(): void {
    this.db.close();
  }

  public integrityCheck(): boolean {
    const row = this.db.prepare("PRAGMA integrity_check").get() as
      | { integrity_check?: string }
      | undefined;
    return row?.integrity_check === "ok";
  }

  // --- Graphiti-inherited: Episodes & Bi-Temporal Edges ---

  public addEpisode(params: {
    project_id: string;
    git_sha: string;
    kind: "commit" | "verify" | "bugfix" | "manual";
    source_ref: string;
    occurred_at?: string;
  }): string {
    const id = `ep_${randomUUID()}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO episodes (id, project_id, git_sha, kind, source_ref, occurred_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        params.project_id,
        params.git_sha,
        params.kind,
        params.source_ref,
        params.occurred_at ?? now,
        now,
      );
    return id;
  }

  public addEdge(params: {
    project_id: string;
    src_id: string;
    rel: string;
    dst_id: string;
    source_episode_id: string;
    valid_at?: string;
  }): string {
    const id = `ed_${randomUUID()}`;
    const validAt = params.valid_at ?? new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO edges (id, project_id, src_id, rel, dst_id, valid_at, source_episode_id)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(id, params.project_id, params.src_id, params.rel, params.dst_id, validAt, params.source_episode_id);
    return id;
  }

  public invalidateEdge(edgeId: string, projectId: string, invalidAt?: string): void {
    const ts = invalidAt ?? new Date().toISOString();
    this.db
      .prepare(
        `UPDATE edges SET invalid_at = ?, expired_at = ?
         WHERE id = ? AND project_id = ? AND invalid_at IS NULL`,
      )
      .run(ts, ts, edgeId, projectId);
  }

  // --- Mem0 + Graphiti inherited: Lifecycle, Deduplication, History & Bi-Temporal Supersession ---

  public addMemory(params: {
    project_id: string;
    scope: MemoryScope;
    kind: MemoryKind;
    entity_key: string;
    content: string;
    source_ref: string;
    git_sha: string;
    files?: string[];
    error_sig?: string;
    valid_at?: string;
    reason?: string;
  }): { id: string; deduplicated: boolean; superseded_ids: string[] } {
    const now = new Date().toISOString();
    const validAt = params.valid_at ?? now;
    const contentHash = hashContent(params.content);
    const filesJson = JSON.stringify(params.files ?? []);

    // Deterministic deduplication inside project + scope + entity_key
    const existing = this.db
      .prepare(
        `SELECT id FROM memories
         WHERE project_id = ? AND scope = ? AND entity_key = ? AND content_hash = ? AND status = 'active'
         LIMIT 1`,
      )
      .get(params.project_id, params.scope, params.entity_key, contentHash) as
      | { id: string }
      | undefined;

    if (existing) {
      return { id: existing.id, deduplicated: true, superseded_ids: [] };
    }

    const episodeId = this.addEpisode({
      project_id: params.project_id,
      git_sha: params.git_sha,
      kind: params.kind === "failure_sig" ? "bugfix" : "manual",
      source_ref: params.source_ref,
      occurred_at: validAt,
    });

    const id = `mem_${randomUUID()}`;
    const supersededIds: string[] = [];

    this.db.exec("BEGIN");
    try {
      // Auto-supersede prior active memories with the same entity_key (decisions & conventions)
      if (params.kind === "decision" || params.kind === "convention") {
        const priors = this.db
          .prepare(
            `SELECT id, content FROM memories
             WHERE project_id = ? AND scope = ? AND entity_key = ? AND status = 'active'`,
          )
          .all(params.project_id, params.scope, params.entity_key) as Array<{
          id: string;
          content: string;
        }>;

        for (const p of priors) {
          this.db
            .prepare(
              `UPDATE memories SET status = 'superseded', invalid_at = ?, superseded_by = ?
               WHERE id = ? AND project_id = ?`,
            )
            .run(validAt, id, p.id, params.project_id);
          this.db
            .prepare(
              `INSERT INTO memory_history (id, memory_id, prev_content, new_content, reason, changed_at)
               VALUES (?, ?, ?, ?, ?, ?)`,
            )
            .run(
              `mh_${randomUUID()}`,
              p.id,
              p.content,
              params.content,
              params.reason ?? `superseded_by:${id}`,
              now,
            );
          this.addEdge({
            project_id: params.project_id,
            src_id: id,
            rel: "supersedes",
            dst_id: p.id,
            source_episode_id: episodeId,
            valid_at: validAt,
          });
          supersededIds.push(p.id);
        }
      }

      this.db
        .prepare(
          `INSERT INTO memories (
            id, project_id, scope, kind, entity_key, content, content_hash,
            error_sig, files_json, status, valid_at, source_episode_id, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)`,
        )
        .run(
          id,
          params.project_id,
          params.scope,
          params.kind,
          params.entity_key,
          params.content,
          contentHash,
          params.error_sig ?? null,
          filesJson,
          validAt,
          episodeId,
          now,
        );

      this.db
        .prepare(
          `INSERT INTO memories_fts (id, project_id, entity_key, content, error_sig, files_json)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          params.project_id,
          params.entity_key,
          params.content,
          params.error_sig ?? "",
          filesJson,
        );

      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }

    return { id, deduplicated: false, superseded_ids: supersededIds };
  }

  public updateMemory(params: {
    project_id: string;
    id: string;
    content: string;
    reason: string;
  }): boolean {
    const existing = this.db
      .prepare("SELECT id, content FROM memories WHERE id = ? AND project_id = ?")
      .get(params.id, params.project_id) as { id: string; content: string } | undefined;
    if (!existing) return false;

    const now = new Date().toISOString();
    const newHash = hashContent(params.content);
    this.db.exec("BEGIN");
    try {
      this.db
        .prepare(
          `UPDATE memories SET content = ?, content_hash = ?
           WHERE id = ? AND project_id = ?`,
        )
        .run(params.content, newHash, params.id, params.project_id);

      this.db
        .prepare(
          `INSERT INTO memory_history (id, memory_id, prev_content, new_content, reason, changed_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(`mh_${randomUUID()}`, params.id, existing.content, params.content, params.reason, now);

      this.db
        .prepare("DELETE FROM memories_fts WHERE id = ? AND project_id = ?")
        .run(params.id, params.project_id);
      const updated = this.db
        .prepare("SELECT entity_key, error_sig, files_json FROM memories WHERE id = ? AND project_id = ?")
        .get(params.id, params.project_id) as {
        entity_key: string;
        error_sig: string | null;
        files_json: string;
      };
      this.db
        .prepare(
          `INSERT INTO memories_fts (id, project_id, entity_key, content, error_sig, files_json)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(
          params.id,
          params.project_id,
          updated.entity_key,
          params.content,
          updated.error_sig ?? "",
          updated.files_json,
        );
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    return true;
  }

  public invalidateMemory(projectId: string, id: string, reason: string): boolean {
    const existing = this.db
      .prepare("SELECT id, content FROM memories WHERE id = ? AND project_id = ?")
      .get(id, projectId) as { id: string; content: string } | undefined;
    if (!existing) return false;
    const now = new Date().toISOString();
    this.db
      .prepare("UPDATE memories SET status = 'superseded', invalid_at = ? WHERE id = ? AND project_id = ?")
      .run(now, id, projectId);
    this.db
      .prepare(
        `INSERT INTO memory_history (id, memory_id, prev_content, new_content, reason, changed_at)
         VALUES (?, ?, ?, NULL, ?, ?)`,
      )
      .run(`mh_${randomUUID()}`, id, existing.content, reason, now);
    return true;
  }

  public deleteMemory(projectId: string, id: string): boolean {
    this.db.exec("BEGIN");
    try {
      this.db.prepare("DELETE FROM memories_fts WHERE id = ? AND project_id = ?").run(id, projectId);
      const res = this.db
        .prepare("UPDATE memories SET status = 'deleted' WHERE id = ? AND project_id = ?")
        .run(id, projectId);
      this.db.exec("COMMIT");
      return Number(res.changes) > 0;
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  public getHistory(projectId: string, memoryId: string): Array<{
    id: string;
    prev_content: string | null;
    new_content: string | null;
    reason: string;
    changed_at: string;
  }> {
    return this.db
      .prepare(
        `SELECT h.id, h.prev_content, h.new_content, h.reason, h.changed_at
         FROM memory_history h
         JOIN memories m ON m.id = h.memory_id
         WHERE m.project_id = ? AND h.memory_id = ?
         ORDER BY h.changed_at ASC`,
      )
      .all(projectId, memoryId) as Array<{
      id: string;
      prev_content: string | null;
      new_content: string | null;
      reason: string;
      changed_at: string;
    }>;
  }

  public listEntityKeys(projectId: string): string[] {
    const rows = this.db
      .prepare(
        `SELECT DISTINCT entity_key FROM memories
         WHERE project_id = ? AND status = 'active'
         ORDER BY entity_key ASC`,
      )
      .all(projectId) as Array<{ entity_key: string }>;
    return rows.map((r) => r.entity_key);
  }

  /**
   * Hybrid deterministic recall using Reciprocal Rank Fusion (RRF):
   * combines FTS5/BM25 rank, file/error exact match rank, and recency rank.
   * Supports point-in-time query via `as_of`.
   */
  public recallRRF(params: {
    project_id: string;
    query?: string;
    scope?: MemoryScope;
    entity_key?: string;
    file_path?: string;
    error_sig?: string;
    as_of?: string;
    limit?: number;
  }): Array<MemoryRecord & { rrf_score: number }> {
    const limit = params.limit ?? 10;
    const where: string[] = ["m.project_id = ?", "m.status != 'deleted'"];
    const args: Array<string | number> = [params.project_id];

    if (params.scope) {
      where.push("m.scope = ?");
      args.push(params.scope);
    }
    if (params.entity_key) {
      where.push("m.entity_key = ?");
      args.push(params.entity_key);
    }
    if (params.as_of) {
      where.push("m.valid_at <= ? AND (m.invalid_at IS NULL OR m.invalid_at > ?)");
      args.push(params.as_of, params.as_of);
    } else {
      where.push("m.status = 'active'");
    }

    const baseRows = this.db
      .prepare(
        `SELECT m.* FROM memories m
         WHERE ${where.join(" AND ")}
         ORDER BY m.valid_at DESC`,
      )
      .all(...args) as unknown as MemoryRecord[];

    if (baseRows.length === 0) return [];
    const byId = new Map<string, MemoryRecord>(baseRows.map((r) => [r.id, r]));
    const scores = new Map<string, number>();
    const RRF_K = 60;

    const addRankList = (ids: string[]) => {
      ids.forEach((id, idx) => {
        if (!byId.has(id)) return;
        scores.set(id, (scores.get(id) ?? 0) + 1 / (RRF_K + idx + 1));
      });
    };

    // Rank 1: Recency
    addRankList(baseRows.map((r) => r.id));

    // Rank 2: FTS5 BM25
    if (params.query) {
      const ftsQ = sanitizeFtsQuery(params.query);
      if (ftsQ) {
        const ftsRows = this.db
          .prepare(
            `SELECT id FROM memories_fts
             WHERE project_id = ? AND memories_fts MATCH ?
             ORDER BY bm25(memories_fts) ASC`,
          )
          .all(params.project_id, ftsQ) as Array<{ id: string }>;
        addRankList(ftsRows.map((r) => r.id));
      }
    }

    // Rank 3: File / Error exact affinity
    if (params.file_path || params.error_sig) {
      const matched: string[] = [];
      for (const r of baseRows) {
        const fileMatch = params.file_path
          ? r.files_json.toLowerCase().includes(params.file_path.replace(/\\/g, "/").toLowerCase())
          : false;
        const errMatch = params.error_sig
          ? (r.error_sig ?? "").toLowerCase().includes(params.error_sig.toLowerCase())
          : false;
        if (fileMatch || errMatch) matched.push(r.id);
      }
      addRankList(matched);
    }

    return [...scores.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, limit)
      .map(([id, score]) => ({
        ...byId.get(id)!,
        rrf_score: Number(score.toFixed(6)),
      }));
  }

  // --- Memori-inherited: Execution-Native Event Trace & Context Pack ---

  public recordEvent(params: {
    run_id: string;
    agent_id: string;
    project_id: string;
    task_id?: string | null;
    git_sha: string;
    tool_name: string;
    files?: string[];
    error_sig?: string | null;
    diff_sha256?: string | null;
    outcome: "ok" | "blocked" | "failed" | "incomplete";
  }): string {
    const id = `evt_${randomUUID()}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO execution_events (
          id, run_id, agent_id, project_id, task_id, git_sha,
          tool_name, files_json, error_sig, diff_sha256, outcome, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        params.run_id,
        params.agent_id,
        params.project_id,
        params.task_id ?? null,
        params.git_sha,
        params.tool_name,
        JSON.stringify(params.files ?? []),
        params.error_sig ?? null,
        params.diff_sha256 ?? null,
        params.outcome,
        now,
      );
    return id;
  }

  public recallLastVerifiedState(projectId: string, taskId?: string): ExecutionEventRecord | null {
    const row = taskId
      ? this.db
          .prepare(
            `SELECT * FROM execution_events
             WHERE project_id = ? AND task_id = ? AND tool_name = 'ucgf_verify_gate'
             ORDER BY created_at DESC LIMIT 1`,
          )
          .get(projectId, taskId)
      : this.db
          .prepare(
            `SELECT * FROM execution_events
             WHERE project_id = ? AND tool_name = 'ucgf_verify_gate'
             ORDER BY created_at DESC LIMIT 1`,
          )
          .get(projectId);
    return (row as unknown as ExecutionEventRecord) ?? null;
  }

  public buildContextPack(params: {
    project_id: string;
    query?: string;
    target_files?: string[];
    budget_tokens: number;
  }): {
    active_decisions: MemoryRecord[];
    matching_failures: MemoryRecord[];
    entity_keys: string[];
    token_estimate: number;
  } {
    const decisions = this.recallRRF({
      project_id: params.project_id,
      query: params.query,
      limit: 15,
    }).filter((m) => m.kind === "decision" || m.kind === "convention");

    const failures: MemoryRecord[] = [];
    const seenFail = new Set<string>();
    for (const f of params.target_files ?? []) {
      const hits = this.recallRRF({
        project_id: params.project_id,
        file_path: f,
        limit: 5,
      }).filter((m) => m.kind === "failure_sig" && !seenFail.has(m.id));
      for (const h of hits) {
        seenFail.add(h.id);
        failures.push(h);
      }
    }

    const packedDecisions: MemoryRecord[] = [];
    const packedFailures: MemoryRecord[] = [];
    let usedTokens = 0;

    for (const d of decisions) {
      const cost = estimateTokens(`${d.entity_key}: ${d.content}`);
      if (usedTokens + cost > params.budget_tokens) break;
      packedDecisions.push(d);
      usedTokens += cost;
    }

    for (const f of failures) {
      const cost = estimateTokens(`${f.entity_key}: ${f.error_sig ?? ""} ${f.content}`);
      if (usedTokens + cost > params.budget_tokens) break;
      packedFailures.push(f);
      usedTokens += cost;
    }

    return {
      active_decisions: packedDecisions,
      matching_failures: packedFailures,
      entity_keys: this.listEntityKeys(params.project_id),
      token_estimate: usedTokens,
    };
  }

  public getStats(projectId: string): {
    episodes: number;
    active_memories: number;
    superseded_memories: number;
    edges: number;
    events: number;
  } {
    const count = (sql: string, ...args: string[]) =>
      Number((this.db.prepare(sql).get(...args) as { c: number }).c);
    return {
      episodes: count("SELECT COUNT(*) as c FROM episodes WHERE project_id = ?", projectId),
      active_memories: count(
        "SELECT COUNT(*) as c FROM memories WHERE project_id = ? AND status = 'active'",
        projectId,
      ),
      superseded_memories: count(
        "SELECT COUNT(*) as c FROM memories WHERE project_id = ? AND status = 'superseded'",
        projectId,
      ),
      edges: count("SELECT COUNT(*) as c FROM edges WHERE project_id = ?", projectId),
      events: count("SELECT COUNT(*) as c FROM execution_events WHERE project_id = ?", projectId),
    };
  }
}
