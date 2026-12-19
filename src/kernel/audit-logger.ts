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
  private lastHash = "GENESIS";

  constructor(projectRoot: string) {
    const dir = path.join(projectRoot, ".ucgf", "audit");
    fs.mkdirSync(dir, { recursive: true });
    this.logPath = path.join(dir, "audit.jsonl");
    if (fs.existsSync(this.logPath)) {
      const content = fs.readFileSync(this.logPath, "utf8").trim();
      if (content) {
        const lines = content.split(/\r?\n/);
        const last = lines[lines.length - 1];
        if (last) {
          try {
            const parsed = JSON.parse(last) as Partial<AuditEntry>;
            if (typeof parsed.entry_hash === "string") {
              this.lastHash = parsed.entry_hash;
            }
          } catch {
            this.lastHash = "CORRUPTED_TAIL";
          }
        }
      }
    }
  }

  public log(params: {
    action: string;
    project_id: string;
    git_sha: string | null;
    status: string;
    summary: string;
  }): AuditEntry {
    const timestamp = new Date().toISOString();
    const payload = JSON.stringify({
      timestamp,
      action: params.action,
      project_id: params.project_id,
      git_sha: params.git_sha,
      status: params.status,
      summary: params.summary,
      prev_hash: this.lastHash,
    });
    const entry_hash = createHash("sha256").update(payload).digest("hex");
    const entry: AuditEntry = {
      timestamp,
      action: params.action,
      project_id: params.project_id,
      git_sha: params.git_sha,
      status: params.status,
      summary: params.summary,
      prev_hash: this.lastHash,
      entry_hash,
    };
    fs.appendFileSync(this.logPath, `${JSON.stringify(entry)}\n`, "utf8");
    this.lastHash = entry_hash;
    return entry;
  }

  public verifyChain(): { valid: boolean; count: number; brokenAt?: number } {
    if (!fs.existsSync(this.logPath)) return { valid: true, count: 0 };
    const content = fs.readFileSync(this.logPath, "utf8").trim();
    if (!content) return { valid: true, count: 0 };
    const lines = content.split(/\r?\n/);
    let expectedPrev = "GENESIS";
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      let entry: AuditEntry;
      try {
        entry = JSON.parse(line) as AuditEntry;
      } catch {
        return { valid: false, count: lines.length, brokenAt: i };
      }
      if (entry.prev_hash !== expectedPrev) {
        return { valid: false, count: lines.length, brokenAt: i };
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
        return { valid: false, count: lines.length, brokenAt: i };
      }
      expectedPrev = entry.entry_hash;
    }
    return { valid: true, count: lines.length };
  }
}
