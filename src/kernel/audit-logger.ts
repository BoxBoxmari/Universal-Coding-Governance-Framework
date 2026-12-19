import { createHash } from "node:crypto";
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

  /**
   * issue #6: cross-process mutual exclusion for the audit chain. Uses an
   * exclusive-create lock file with bounded wait + stale-lock recovery.
   */
  private withLock<T>(fn: () => T): T {
    const started = Date.now();
    const waitArray = new Int32Array(new SharedArrayBuffer(4));
    let fd: number | null = null;
    while (fd === null) {
      try {
        fd = fs.openSync(this.lockPath, "wx");
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
        try {
          const st = fs.statSync(this.lockPath);
          if (Date.now() - st.mtimeMs > 10_000) {
            fs.rmSync(this.lockPath, { force: true });
            continue;
          }
        } catch {
          // Lock disappeared between open and stat: retry immediately.
        }
        if (Date.now() - started > 5_000) {
          throw new Error(`Audit log lock timeout after 5000ms: ${this.lockPath}`);
        }
        Atomics.wait(waitArray, 0, 0, 10);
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
      try {
        fs.rmSync(this.lockPath, { force: true });
      } catch {
        // a stale-lock recovery may already have removed it
      }
    }
  }

  /** Reads the current tail hash from disk (never cached across processes). */
  private readTailHash(): string {
    if (!fs.existsSync(this.logPath)) return "GENESIS";
    const content = fs.readFileSync(this.logPath, "utf8").trim();
    if (!content) return "GENESIS";
    const lines = content.split(/\r?\n/);
    const last = lines[lines.length - 1];
    if (!last) return "GENESIS";
    try {
      const parsed = JSON.parse(last) as Partial<AuditEntry>;
      return typeof parsed.entry_hash === "string" ? parsed.entry_hash : "CORRUPTED_TAIL";
    } catch {
      return "CORRUPTED_TAIL";
    }
  }

  private readCheckpoint(): { count: number; head_hash: string } | null {
    if (!fs.existsSync(this.headPath)) return null;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.headPath, "utf8")) as {
        count?: unknown;
        head_hash?: unknown;
      };
      if (typeof parsed.count === "number" && typeof parsed.head_hash === "string") {
        return { count: parsed.count, head_hash: parsed.head_hash };
      }
    } catch {
      // corrupt checkpoint is treated as absent
    }
    return null;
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
      fs.appendFileSync(this.logPath, `${JSON.stringify(entry)}\n`, "utf8");
      // Head checkpoint lets verifyChain detect tail truncation/rewrites of the
      // log file itself (an attacker able to rewrite BOTH files can still forge
      // an unkeyed chain; that limit stays documented).
      const count = fs
        .readFileSync(this.logPath, "utf8")
        .split(/\r?\n/)
        .filter((line) => line.trim().length > 0).length;
      fs.writeFileSync(
        this.headPath,
        JSON.stringify({ count, head_hash: entry_hash, updated_at: timestamp }) + "\n",
        "utf8",
      );
      return entry;
    });
  }

  public verifyChain(): {
    valid: boolean;
    count: number;
    brokenAt?: number;
    reason?: string;
    checkpoint_verified?: boolean;
  } {
    if (!fs.existsSync(this.logPath)) return { valid: true, count: 0, checkpoint_verified: false };
    const content = fs.readFileSync(this.logPath, "utf8").trim();
    if (!content) return { valid: true, count: 0, checkpoint_verified: false };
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
    const checkpoint = this.readCheckpoint();
    if (checkpoint) {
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
    return { valid: true, count: lines.length, checkpoint_verified: false };
  }
}
