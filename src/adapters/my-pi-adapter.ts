import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { ScopeGuard } from "../kernel/scope-guard.js";

export class PreconditionError extends Error {
  constructor(message: string, public readonly code: string) {
    super(message);
    this.name = "PreconditionError";
  }
}

export function sha256Hex(content: string | Buffer): string {
  return createHash("sha256").update(content).digest("hex");
}

/**
 * Provides safe, SHA-256 guarded filesystem operations matching the my-pi safety contract.
 */
export class MyPiAdapter {
  constructor(private readonly scopeGuard: ScopeGuard) {}

  public readFileWithHash(inputPath: string): { relPath: string; content: string; sha256: string } {
    const { absPath, relPath } = this.scopeGuard.assertSafePath(inputPath);
    const buf = fs.readFileSync(absPath);
    return {
      relPath,
      content: buf.toString("utf8"),
      sha256: sha256Hex(buf),
    };
  }

  public safeWrite(params: {
    path: string;
    content: string;
    expected_sha256?: string;
    create_only?: boolean;
  }): { written_path: string; new_sha256: string; bytes_written: number } {
    const { absPath, relPath } = this.scopeGuard.assertSafePath(params.path);
    const exists = fs.existsSync(absPath);

    if (params.create_only && exists) {
      throw new PreconditionError(
        `File already exists and create_only=true: ${relPath}`,
        "FILE_ALREADY_EXISTS",
      );
    }

    if (exists) {
      if (!params.expected_sha256) {
        throw new PreconditionError(
          `expected_sha256 is required when overwriting existing file: ${relPath}`,
          "MISSING_SHA256_PRECONDITION",
        );
      }
      const currentHash = sha256Hex(fs.readFileSync(absPath));
      if (currentHash.toLowerCase() !== params.expected_sha256.toLowerCase()) {
        throw new PreconditionError(
          `SHA-256 mismatch for ${relPath}: expected ${params.expected_sha256}, actual ${currentHash}`,
          "SHA256_PRECONDITION_FAILED",
        );
      }
    }

    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    const tmpPath = `${absPath}.ucgf.${randomUUID()}.tmp`;
    const buf = Buffer.from(params.content, "utf8");
    try {
      fs.writeFileSync(tmpPath, buf);
      fs.renameSync(tmpPath, absPath);
    } catch (err) {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      throw err;
    }

    return {
      written_path: relPath,
      new_sha256: sha256Hex(buf),
      bytes_written: buf.byteLength,
    };
  }
}
