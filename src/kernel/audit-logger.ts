import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface AuditEntry {
  timestamp: string;
  action: string;
  project_id: string;
  git_sha: string | null;
  status: string;
  summary: string;
  prev_hash: string;
  entry_hash: string;
}

interface LockInfo {
  pid?: unknown;
  token?: unknown;
  created_at?: unknown;
}

type CheckpointState =
  | { kind: "missing" }
  | { kind: "ok"; count: number; head_hash: string }
  | { kind: "corrupt" };

const LOCK_STALE_MS = 10_000;
const LOCK_WAIT_MS = 5_000;
const TAIL_CHUNK_BYTES = 64 * 1024;

function readTextOrNull(filePath: string): string | null {
  try {
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function parseLockInfo(raw: string | null): LockInfo | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed as LockInfo;
  } catch {
    return null;
  }
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

export class AuditLogger {
  private readonly logPath: string;
  private readonly lockPath: string;
  private readonly headPath: string;

  constructor(projectRoot: string) {
    const dir = path.join(projectRoot, ".ucgf", "audit");
    fs.mkdirSync(dir, { recursive: true });
    this.logPath = path.join(dir, "audit.jsonl");
    this.lockPath = path.join(dir, "audit.lock");
    this.headPath = path.join(dir, "audit-head.json");
  }

  private isStaleLock(stat: fs.Stats | null, info: LockInfo | null): boolean {
    if (!stat) return false;
    const ageMs = Date.now() - stat.mtimeMs;
    if (info && typeof info.pid === "number") {
      // A live owner is never stale-reclaimed. Only a dead PID (owner crashed)
      // or a long-lived lock owned by this same process (deadlock guard) can be.
      if (!isProcessAlive(info.pid)) return true;
      return info.pid === process.pid && ageMs > LOCK_STALE_MS;
    }
    // Legacy/corrupt lock without owner metadata: only reclaim after the stale window.
    return ageMs > LOCK_STALE_MS;
  }

  /**
   * issue #6: cross-process mutual exclusion for the audit chain. Uses an
   * exclusive-create lock file with PID liveness checks (never steals from a
   * live owner), bounded wait, and ownership-token verified release.
   */
  private withLock<T>(fn: () => T): T {
    const started = Date.now();
    const waitArray = new Int32Array(new SharedArrayBuffer(4));
    const token = `${process.pid}-${Date.now()}-${randomUUID()}`;
    const waitOrTimeout = (): void => {
      if (Date.now() - started > LOCK_WAIT_MS) {
        throw new Error(`Audit log lock timeout after ${LOCK_WAIT_MS}ms: ${this.lockPath}`);
      }
      Atomics.wait(waitArray, 0, 0, 10);
    };
    let fd: number | null = null;
    while (fd === null) {
      try {
        fd = fs.openSync(this.lockPath, "wx");
        fs.writeFileSync(
          fd,
          JSON.stringify({ pid: process.pid, token, created_at: new Date().toISOString() }),
          "utf8",
        );
      } catch (err) {
        if (fd !== null) {
          try {
            fs.closeSync(fd);
          } catch {
            // ignore close error on failed lock write
          }
          try {
            fs.rmSync(this.lockPath, { force: true });
          } catch {
            // ignore cleanup failure
          }
          fd = null;
        }
        if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
        let stat: fs.Stats | null = null;
        try {
          stat = fs.statSync(this.lockPath);
        } catch {
          // Lock disappeared between open and stat: retry with timeout/backoff.
          waitOrTimeout();
          continue;
        }
        const info = parseLockInfo(readTextOrNull(this.lockPath));
        if (this.isStaleLock(stat, info)) {
          // Re-check immediately before unlink so a lock just acquired by a new
          // owner with live PID metadata is not removed.
          let latestStat: fs.Stats | null = null;
          try {
            latestStat = fs.statSync(this.lockPath);
          } catch {
            waitOrTimeout();
            continue;
          }
          const latestInfo = parseLockInfo(readTextOrNull(this.lockPath));
          if (this.isStaleLock(latestStat, latestInfo)) {
            try {
              fs.rmSync(this.lockPath, { force: true });
            } catch {
              // another waiter may have reclaimed it
            }
          }
          waitOrTimeout();
          continue;
        }
        waitOrTimeout();
      }
    }
    try {
      return fn();
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close errors on the lock descriptor
      }
      const current = parseLockInfo(readTextOrNull(this.lockPath));
      if (!current || current.token === token) {
        try {
          fs.rmSync(this.lockPath, { force: true });
        } catch {
          // a stale-lock recovery may already have removed it
        }
      }
    }
  }

  /** Reads the last non-empty line using bounded tail reads, not the whole file. */
  private readLastNonEmptyLine(): string | null {
    if (!fs.existsSync(this.logPath)) return null;
    let fd: number;
    try {
      fd = fs.openSync(this.logPath, "r");
    } catch {
      return null;
    }
    try {
      const size = fs.fstatSync(fd).size;
      if (size === 0) return null;
      let pos = size;
      let carry = Buffer.alloc(0);
      while (pos > 0) {
        const readSize = Math.min(TAIL_CHUNK_BYTES, pos);
        pos -= readSize;
        const chunk = Buffer.allocUnsafe(readSize);
        const bytesRead = fs.readSync(fd, chunk, 0, readSize, pos);
        carry = Buffer.concat([chunk.subarray(0, bytesRead), carry]);
        const text = carry.toString("utf8");
        const trimmedEnd = text.replace(/\s+$/, "");
        if (!trimmedEnd) continue;
        const lastNewline = trimmedEnd.lastIndexOf("\n");
        if (lastNewline !== -1) {
          return trimmedEnd.slice(lastNewline + 1).replace(/\r$/, "").trim();
        }
        if (pos === 0) {
          return trimmedEnd.replace(/\r$/, "").trim();
        }
        // The current tail chunk begins mid-line; read one chunk further back.
      }
      return null;
    } finally {
      fs.closeSync(fd);
    }
  }

  /**
   * Appends one JSONL record, first adding a newline if the file does not end
   * with one (e.g. after a manual truncation), so two records never share a line.
   */
  private appendRecord(entry: AuditEntry): void {
    let prefix = "";
    if (fs.existsSync(this.logPath)) {
      const size = fs.statSync(this.logPath).size;
      if (size > 0) {
        const fd = fs.openSync(this.logPath, "r");
        try {
          const last = Buffer.alloc(1);
          fs.readSync(fd, last, 0, 1, size - 1);
          if (last[0] !== 0x0a) prefix = "\n";
        } finally {
          fs.closeSync(fd);
        }
      }
    }
    fs.appendFileSync(this.logPath, `${prefix}${JSON.stringify(entry)}\n`, "utf8");
  }

  /** Reads the current tail hash from disk (never cached across processes). */
  private readTailHash(): string {
    const last = this.readLastNonEmptyLine();
    if (!last) return "GENESIS";
    try {
      const parsed = JSON.parse(last) as Partial<AuditEntry>;
      return typeof parsed.entry_hash === "string" ? parsed.entry_hash : "CORRUPTED_TAIL";
    } catch {
      return "CORRUPTED_TAIL";
    }
  }

  private countLogEntries(): number {
    if (!fs.existsSync(this.logPath)) return 0;
    const content = fs.readFileSync(this.logPath, "utf8");
    if (!content.trim()) return 0;
    return content.split(/\r?\n/).filter((line) => line.trim().length > 0).length;
  }

  private readCheckpointState(): CheckpointState {
    if (!fs.existsSync(this.headPath)) return { kind: "missing" };
    try {
      const parsed = JSON.parse(fs.readFileSync(this.headPath, "utf8")) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const p = parsed as { count?: unknown; head_hash?: unknown };
        if (
          typeof p.count === "number" &&
          Number.isInteger(p.count) &&
          p.count >= 0 &&
          typeof p.head_hash === "string" &&
          p.head_hash.length > 0
        ) {
          return { kind: "ok", count: p.count, head_hash: p.head_hash };
        }
      }
    } catch {
      // corrupt checkpoint is reported as such, never treated as absent
    }
    return { kind: "corrupt" };
  }

  private writeCheckpointAtomic(count: number, headHash: string, updatedAt: string): void {
    const tmpPath = `${this.headPath}.${process.pid}.${randomUUID()}.tmp`;
    try {
      fs.writeFileSync(
        tmpPath,
        JSON.stringify({ count, head_hash: headHash, updated_at: updatedAt }) + "\n",
        "utf8",
      );
      fs.renameSync(tmpPath, this.headPath);
    } catch (err) {
      try {
        fs.rmSync(tmpPath, { force: true });
      } catch {
        // ignore temp cleanup failure
      }
      throw err;
    }
  }

  public log(params: {
    action: string;
    project_id: string;
    git_sha: string | null;
    status: string;
    summary: string;
  }): AuditEntry {
    // issue #6: re-read the tail under the lock so a long-running MCP server and
    // a CLI process appending concurrently never fork the chain.
    return this.withLock(() => {
      const prevHash = this.readTailHash();
      const checkpoint = this.readCheckpointState();
      // Keep append O(1) in the normal case: trust the checkpoint count when it
      // anchors the current tail; only scan the log for missing/corrupt/drifted
      // checkpoints (first write, crash recovery, external modification).
      // Gap 3 (post-#17): only advance a checkpoint that still anchors the tail,
      // or start one at genesis. A missing/corrupt/drifted checkpoint means the
      // log or the checkpoint was changed outside this class; re-anchoring here
      // would let "truncate + delete checkpoint + any write" verify as valid.
      // The entry is still appended (never drop audit data); recovery is the
      // explicit, logged `reanchor()`.
      const anchored = checkpoint.kind === "ok" && checkpoint.head_hash === prevHash;
      const genesis = checkpoint.kind === "missing" && prevHash === "GENESIS";
      const countBefore = anchored ? checkpoint.count : 0;
      const timestamp = new Date().toISOString();
      const payload = JSON.stringify({
        timestamp,
        action: params.action,
        project_id: params.project_id,
        git_sha: params.git_sha,
        status: params.status,
        summary: params.summary,
        prev_hash: prevHash,
      });
      const entry_hash = createHash("sha256").update(payload).digest("hex");
      const entry: AuditEntry = {
        timestamp,
        action: params.action,
        project_id: params.project_id,
        git_sha: params.git_sha,
        status: params.status,
        summary: params.summary,
        prev_hash: prevHash,
        entry_hash,
      };
      this.appendRecord(entry);
      if (!anchored && !genesis) return entry;
      // Head checkpoint lets verifyChain detect tail truncation/rewrites of the
      // log file itself (an attacker able to rewrite BOTH files can still forge
      // an unkeyed chain; that limit stays documented). Atomic temp+rename keeps
      // concurrent verifyChain readers from seeing a partial checkpoint.
      this.writeCheckpointAtomic(countBefore + 1, entry_hash, timestamp);
      return entry;
    });
  }

  /**
   * Gap 3 (post-#17): explicit operator recovery after a checkpoint went
   * missing/corrupt/out of sync. Refuses a log whose hash links are broken,
   * then appends an `audit_reanchored` entry (so the event stays in the chain
   * forever) and anchors the checkpoint to it. Intended for a human via
   * `ucgf audit reanchor --reason ...`, never for an agent tool surface.
   */
  public reanchor(params: { project_id: string; git_sha: string | null; reason: string }): AuditEntry {
    if (!params.reason || !params.reason.trim()) {
      throw new Error("Refusing to re-anchor: --reason must be a non-empty string.");
    }
    return this.withLock(() => {
      const links = this.verifyLinks();
      if (!links.valid) {
        throw new Error(
          `Refusing to re-anchor: audit log hash links are broken at line ${links.brokenAt} (${links.reason}).`,
        );
      }
      const before = this.readCheckpointState();
      const prevHash = this.readTailHash();
      const timestamp = new Date().toISOString();
      const summary =
        `reason=${JSON.stringify(params.reason)} entries=${links.count} ` +
        `previous_checkpoint=${before.kind === "ok" ? `${before.count}:${before.head_hash.slice(0, 12)}` : before.kind}`;
      const payload = JSON.stringify({
        timestamp,
        action: "audit_reanchored",
        project_id: params.project_id,
        git_sha: params.git_sha,
        status: "ok",
        summary,
        prev_hash: prevHash,
      });
      const entry_hash = createHash("sha256").update(payload).digest("hex");
      const entry: AuditEntry = {
        timestamp,
        action: "audit_reanchored",
        project_id: params.project_id,
        git_sha: params.git_sha,
        status: "ok",
        summary,
        prev_hash: prevHash,
        entry_hash,
      };
      this.appendRecord(entry);
      this.writeCheckpointAtomic(links.count + 1, entry_hash, timestamp);
      return entry;
    });
  }

  /** Hash-link check of the log alone (no checkpoint). Caller holds the lock. */
  private verifyLinks(): { valid: boolean; count: number; brokenAt?: number; reason?: string } {
    if (!fs.existsSync(this.logPath)) return { valid: true, count: 0 };
    const content = fs.readFileSync(this.logPath, "utf8").trim();
    if (!content) return { valid: true, count: 0 };
    const lines = content.split(/\r?\n/);
    let expectedPrev = "GENESIS";
    for (let i = 0; i < lines.length; i++) {
      let entry: AuditEntry;
      try {
        entry = JSON.parse(lines[i]!) as AuditEntry;
      } catch {
        return { valid: false, count: lines.length, brokenAt: i, reason: "invalid_json_line" };
      }
      if (entry.prev_hash !== expectedPrev) {
        return { valid: false, count: lines.length, brokenAt: i, reason: "prev_hash_mismatch" };
      }
      const expectedHash = createHash("sha256")
        .update(
          JSON.stringify({
            timestamp: entry.timestamp,
            action: entry.action,
            project_id: entry.project_id,
            git_sha: entry.git_sha,
            status: entry.status,
            summary: entry.summary,
            prev_hash: entry.prev_hash,
          }),
        )
        .digest("hex");
      if (entry.entry_hash !== expectedHash) {
        return { valid: false, count: lines.length, brokenAt: i, reason: "entry_hash_mismatch" };
      }
      expectedPrev = entry.entry_hash;
    }
    return { valid: true, count: lines.length };
  }

  public verifyChain(): {
    valid: boolean;
    count: number;
    brokenAt?: number;
    reason?: string;
    checkpoint_verified?: boolean;
  } {
    return this.withLock(() => {
      const checkpoint = this.readCheckpointState();
      if (checkpoint.kind === "corrupt") {
        return {
          valid: false,
          count: this.countLogEntries(),
          brokenAt: 0,
          reason: "checkpoint_corrupt",
          checkpoint_verified: true,
        };
      }
      if (!fs.existsSync(this.logPath)) {
        if (checkpoint.kind === "ok" && checkpoint.count > 0) {
          return {
            valid: false,
            count: 0,
            brokenAt: 0,
            reason: "checkpoint_mismatch_tail_truncated_or_rewritten",
            checkpoint_verified: true,
          };
        }
        return {
          valid: true,
          count: 0,
          checkpoint_verified: checkpoint.kind === "ok",
        };
      }
      const content = fs.readFileSync(this.logPath, "utf8").trim();
      if (!content) {
        if (checkpoint.kind === "ok" && checkpoint.count > 0) {
          return {
            valid: false,
            count: 0,
            brokenAt: 0,
            reason: "checkpoint_mismatch_tail_truncated_or_rewritten",
            checkpoint_verified: true,
          };
        }
        return {
          valid: true,
          count: 0,
          checkpoint_verified: checkpoint.kind === "ok",
        };
      }
      const lines = content.split(/\r?\n/);
      let expectedPrev = "GENESIS";
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]!;
        let entry: AuditEntry;
        try {
          entry = JSON.parse(line) as AuditEntry;
        } catch {
          return { valid: false, count: lines.length, brokenAt: i, reason: "invalid_json_line" };
        }
        if (entry.prev_hash !== expectedPrev) {
          return { valid: false, count: lines.length, brokenAt: i, reason: "prev_hash_mismatch" };
        }
        const payload = JSON.stringify({
          timestamp: entry.timestamp,
          action: entry.action,
          project_id: entry.project_id,
          git_sha: entry.git_sha,
          status: entry.status,
          summary: entry.summary,
          prev_hash: entry.prev_hash,
        });
        const expectedHash = createHash("sha256").update(payload).digest("hex");
        if (entry.entry_hash !== expectedHash) {
          return { valid: false, count: lines.length, brokenAt: i, reason: "entry_hash_mismatch" };
        }
        expectedPrev = entry.entry_hash;
      }
      if (checkpoint.kind === "ok") {
        if (checkpoint.count !== lines.length || checkpoint.head_hash !== expectedPrev) {
          return {
            valid: false,
            count: lines.length,
            brokenAt: Math.min(checkpoint.count, lines.length),
            reason: "checkpoint_mismatch_tail_truncated_or_rewritten",
            checkpoint_verified: true,
          };
        }
        return { valid: true, count: lines.length, checkpoint_verified: true };
      }
      // Gap 3 (post-#17): entries without a checkpoint mean the checkpoint was
      // deleted (log() always writes one from genesis on). Truncating the log and
      // deleting audit-head.json must not verify as valid.
      return {
        valid: false,
        count: lines.length,
        brokenAt: 0,
        reason: "checkpoint_missing",
        checkpoint_verified: false,
      };
    });
  }
}
