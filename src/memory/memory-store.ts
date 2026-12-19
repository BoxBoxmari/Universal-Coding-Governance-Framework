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

CREATE TABLE IF NOT EXISTS synapses (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  src_memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
  dst_memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
  synapse_type TEXT NOT NULL,
  weight REAL NOT NULL DEFAULT 0.5,
  reinforce_count INTEGER NOT NULL DEFAULT 1,
  last_activated_at TEXT NOT NULL,
  last_decayed_at TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(project_id, src_memory_id, dst_memory_id, synapse_type)
);

CREATE INDEX IF NOT EXISTS idx_synapses_src ON synapses(project_id, src_memory_id);
CREATE INDEX IF NOT EXISTS idx_synapses_dst ON synapses(project_id, dst_memory_id);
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
    // issue #14: concurrent writers (MCP server + CLI hook + agents) must wait
    // for the SQLite lock instead of failing immediately with "database is locked".
    this.db.exec("PRAGMA busy_timeout = 5000");
    this.db.exec(SCHEMA_SQL);
    this.migrateSchema();
  }

  /** Additive migrations for databases created by earlier versions. */
  private migrateSchema(): void {
    // issue #14/#2: serialize the check-and-alter across processes. Two fresh
    // processes opening an old DB must not both observe the column missing.
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const columns = this.db.prepare("PRAGMA table_info(synapses)").all() as Array<{ name: string }>;
      if (!columns.some((c) => c.name === "last_decayed_at")) {
        try {
          this.db.exec("ALTER TABLE synapses ADD COLUMN last_decayed_at TEXT");
        } catch (err) {
          // Defensive for older SQLite builds/lock modes: a concurrent migrator
          // already added it, which satisfies this migration.
          if (!(err instanceof Error) || !err.message.includes("duplicate column name")) {
            throw err;
          }
        }
      }
      this.db.exec("COMMIT");
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // transaction may already be rolled back on fatal errors
      }
      throw err;
    }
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

  /**
   * issue #12: validate a backup/restore candidate without modifying it.
   * Opened read-only so verification cannot create WAL/SHM side files.
   */
  public static verifyDatabaseFile(dbPath: string): { ok: boolean; detail: string } {
    if (!fs.existsSync(dbPath)) return { ok: false, detail: "missing file" };
    let db: DatabaseSync | null = null;
    try {
      db = new DatabaseSync(dbPath, { readOnly: true });
      const row = db.prepare("PRAGMA integrity_check").get() as
        | { integrity_check?: string }
        | undefined;
      const detail = row?.integrity_check ?? "no result";
      return { ok: detail === "ok", detail };
    } catch (err) {
      return { ok: false, detail: err instanceof Error ? err.message : String(err) };
    } finally {
      try {
        db?.close();
      } catch {
        // closing a failed read-only handle must not mask the integrity result
      }
    }
  }

  /**
   * Produces a WAL-consistent SQLite snapshot backup via VACUUM INTO.
   */
  public backupTo(destPath: string): void {
    const absDest = path.resolve(destPath);
    fs.mkdirSync(path.dirname(absDest), { recursive: true });
    if (fs.existsSync(absDest)) {
      fs.unlinkSync(absDest);
    }
    const escaped = absDest.replace(/'/g, "''");
    this.db.exec(`VACUUM INTO '${escaped}'`);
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
         ORDER BY h.changed_at ASC, h.rowid ASC`,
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
    neighbor_files?: string[];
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
         ORDER BY m.valid_at DESC, m.rowid DESC`,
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

    // Rank 4: CodeGraph neighbor-hop proximity
    if (params.neighbor_files && params.neighbor_files.length > 0) {
      const loweredNeighbors = params.neighbor_files.map((f) => f.replace(/\\/g, "/").toLowerCase());
      const neighborMatched: string[] = [];
      for (const r of baseRows) {
        const fj = r.files_json.toLowerCase();
        if (loweredNeighbors.some((nf) => fj.includes(nf))) {
          neighborMatched.push(r.id);
        }
      }
      addRankList(neighborMatched);
    }

    return [...scores.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, limit)
      .map(([id, score]) => ({
        ...byId.get(id)!,
        rrf_score: Number(score.toFixed(6)),
      }));
  }

  public deleteByScope(projectId: string, scope: MemoryScope): number {
    this.db.exec("BEGIN");
    try {
      const ids = this.db
        .prepare("SELECT id FROM memories WHERE project_id = ? AND scope = ? AND status != 'deleted'")
        .all(projectId, scope) as Array<{ id: string }>;
      for (const row of ids) {
        this.db
          .prepare("DELETE FROM memories_fts WHERE id = ? AND project_id = ?")
          .run(row.id, projectId);
      }
      const res = this.db
        .prepare("UPDATE memories SET status = 'deleted' WHERE project_id = ? AND scope = ? AND status != 'deleted'")
        .run(projectId, scope);
      this.db.exec("COMMIT");
      return Number(res.changes);
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  public listEvents(
    projectId: string,
    opts?: { task_id?: string; tool_name?: string; limit?: number },
  ): ExecutionEventRecord[] {
    const where = ["project_id = ?"];
    const args: Array<string | number> = [projectId];
    if (opts?.task_id) {
      where.push("task_id = ?");
      args.push(opts.task_id);
    }
    if (opts?.tool_name) {
      where.push("tool_name = ?");
      args.push(opts.tool_name);
    }
    args.push(opts?.limit ?? 20);
    return this.db
      .prepare(
        `SELECT * FROM execution_events
         WHERE ${where.join(" AND ")}
         ORDER BY created_at DESC, rowid DESC LIMIT ?`,
      )
      .all(...args) as unknown as ExecutionEventRecord[];
  }

  // --- Phase 2: neural-memory inherited (Typed Synapses, Spreading Activation, Hebbian, Ebbinghaus Decay) ---

  public linkSynapse(params: {
    project_id: string;
    src_memory_id: string;
    dst_memory_id: string;
    synapse_type: "causes" | "fixes" | "relates_to" | "supersedes" | "co_edited" | "depends_on";
    weight?: number;
  }): { id: string; weight: number; reinforced: boolean } {
    const now = new Date().toISOString();
    const existing = this.db
      .prepare(
        `SELECT id, weight, reinforce_count FROM synapses
         WHERE project_id = ? AND src_memory_id = ? AND dst_memory_id = ? AND synapse_type = ?`,
      )
      .get(params.project_id, params.src_memory_id, params.dst_memory_id, params.synapse_type) as
      | { id: string; weight: number; reinforce_count: number }
      | undefined;

    if (existing) {
      // Hebbian reinforcement: firing together wires together, bounded smoothly at 1.0
      const nextWeight = Number(Math.min(1.0, existing.weight + (1 - existing.weight) * 0.25).toFixed(4));
      this.db
        .prepare(
          `UPDATE synapses SET weight = ?, reinforce_count = ?, last_activated_at = ?
           WHERE id = ? AND project_id = ?`,
        )
        .run(nextWeight, existing.reinforce_count + 1, now, existing.id, params.project_id);
      return { id: existing.id, weight: nextWeight, reinforced: true };
    }

    const id = `syn_${randomUUID()}`;
    const initialWeight = Math.max(0.05, Math.min(1.0, params.weight ?? 0.5));
    this.db
      .prepare(
        `INSERT INTO synapses (
          id, project_id, src_memory_id, dst_memory_id, synapse_type,
          weight, reinforce_count, last_activated_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`,
      )
      .run(
        id,
        params.project_id,
        params.src_memory_id,
        params.dst_memory_id,
        params.synapse_type,
        initialWeight,
        now,
        now,
      );
    return { id, weight: initialWeight, reinforced: false };
  }

  public applyEbbinghausDecay(params: {
    project_id: string;
    half_life_days?: number;
    min_weight?: number;
    now_iso?: string;
  }): { decayed: number; pruned: number } {
    const halfLife = params.half_life_days ?? 30;
    const minWeight = params.min_weight ?? 0.05;
    const nowMs = params.now_iso ? Date.parse(params.now_iso) : Date.now();
    const nowIso = new Date(nowMs).toISOString();

    // issue #11: decay is measured from the later of activation and the last
    // decay application, otherwise every repeated run compounds the same elapsed
    // time again. Acquire the write lock BEFORE reading so a concurrent
    // linkSynapse reinforcement cannot be overwritten from a stale snapshot.
    let decayed = 0;
    let pruned = 0;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const rows = this.db
        .prepare(
          "SELECT id, weight, last_activated_at, last_decayed_at FROM synapses WHERE project_id = ?",
        )
        .all(params.project_id) as Array<{
        id: string;
        weight: number;
        last_activated_at: string;
        last_decayed_at: string | null;
      }>;
      for (const r of rows) {
        const baseIso =
          r.last_decayed_at && Date.parse(r.last_decayed_at) > Date.parse(r.last_activated_at)
            ? r.last_decayed_at
            : r.last_activated_at;
        const elapsedDays = Math.max(0, (nowMs - Date.parse(baseIso)) / 86_400_000);
        if (elapsedDays < 0.001) continue;
        const newWeight = Number((r.weight * Math.pow(0.5, elapsedDays / halfLife)).toFixed(4));
        if (newWeight < minWeight) {
          this.db.prepare("DELETE FROM synapses WHERE id = ? AND project_id = ?").run(r.id, params.project_id);
          pruned += 1;
        } else {
          this.db
            .prepare(
              "UPDATE synapses SET weight = ?, last_decayed_at = ? WHERE id = ? AND project_id = ?",
            )
            .run(newWeight, nowIso, r.id, params.project_id);
          decayed += 1;
        }
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    return { decayed, pruned };
  }

  public recallAssociative(params: {
    project_id: string;
    seed_ids: string[];
    max_hops?: number;
    hop_decay?: number;
    limit?: number;
  }): Array<MemoryRecord & { activation: number; hop: number; via_synapse: string }> {
    const maxHops = params.max_hops ?? 3;
    const hopDecay = params.hop_decay ?? 0.6;
    const limit = params.limit ?? 10;

    const activation = new Map<string, { score: number; hop: number; via: string }>();
    let frontier: Array<{ id: string; energy: number }> = params.seed_ids.map((id) => ({
      id,
      energy: 1.0,
    }));
    const seedSet = new Set(params.seed_ids);

    for (let hop = 1; hop <= maxHops && frontier.length > 0; hop++) {
      const next: Array<{ id: string; energy: number }> = [];
      for (const node of frontier) {
        const edges = this.db
          .prepare(
            `SELECT src_memory_id, dst_memory_id, synapse_type, weight FROM synapses
             WHERE project_id = ? AND (src_memory_id = ? OR dst_memory_id = ?)`,
          )
          .all(params.project_id, node.id, node.id) as Array<{
          src_memory_id: string;
          dst_memory_id: string;
          synapse_type: string;
          weight: number;
        }>;

        for (const e of edges) {
          const neighbor = e.src_memory_id === node.id ? e.dst_memory_id : e.src_memory_id;
          if (seedSet.has(neighbor)) continue;
          const energy = node.energy * e.weight * hopDecay;
          if (energy < 0.05) continue;
          const prev = activation.get(neighbor);
          if (!prev || energy > prev.score) {
            activation.set(neighbor, { score: energy, hop, via: e.synapse_type });
            next.push({ id: neighbor, energy });
          }
        }
      }
      frontier = next;
    }

    const sorted = [...activation.entries()].sort((a, b) => b[1].score - a[1].score).slice(0, limit);
    const results: Array<MemoryRecord & { activation: number; hop: number; via_synapse: string }> = [];
    for (const [id, info] of sorted) {
      const row = this.db
        .prepare("SELECT * FROM memories WHERE id = ? AND project_id = ? AND status = 'active'")
        .get(id, params.project_id) as unknown as MemoryRecord | undefined;
      if (row) {
        results.push({
          ...row,
          activation: Number(info.score.toFixed(4)),
          hop: info.hop,
          via_synapse: info.via,
        });
      }
    }
    return results;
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
             WHERE project_id = ? AND task_id = ? AND tool_name = 'ucgf_verify_gate' AND outcome = 'ok'
             ORDER BY created_at DESC, rowid DESC LIMIT 1`,
          )
          .get(projectId, taskId)
      : this.db
          .prepare(
            `SELECT * FROM execution_events
             WHERE project_id = ? AND tool_name = 'ucgf_verify_gate' AND outcome = 'ok'
             ORDER BY created_at DESC, rowid DESC LIMIT 1`,
          )
          .get(projectId);
    return (row as unknown as ExecutionEventRecord) ?? null;
  }

  public recallLastGateAttempt(projectId: string, taskId?: string): ExecutionEventRecord | null {
    const row = taskId
      ? this.db
          .prepare(
            `SELECT * FROM execution_events
             WHERE project_id = ? AND task_id = ? AND tool_name = 'ucgf_verify_gate'
             ORDER BY created_at DESC, rowid DESC LIMIT 1`,
          )
          .get(projectId, taskId)
      : this.db
          .prepare(
            `SELECT * FROM execution_events
             WHERE project_id = ? AND tool_name = 'ucgf_verify_gate'
             ORDER BY created_at DESC, rowid DESC LIMIT 1`,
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
    synapses: number;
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
      synapses: count("SELECT COUNT(*) as c FROM synapses WHERE project_id = ?", projectId),
      events: count("SELECT COUNT(*) as c FROM execution_events WHERE project_id = ?", projectId),
    };
  }
}
