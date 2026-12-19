import { randomUUID } from "node:crypto";
import type { EnforcementLevel, ResponseStatus } from "./types.js";

export interface FreshnessInfo {
  index_sha: string | null;
  stale: boolean;
}

export interface UcgfResponseEnvelope<T> {
  request_id: string;
  project_id: string;
  git_sha: string | null;
  status: ResponseStatus;
  enforcement_level: EnforcementLevel;
  freshness: FreshnessInfo;
  sources: string[];
  evidence_refs: string[];
  error_code: string | null;
  data: T;
}

export function createEnvelope<T>(params: {
  project_id: string;
  git_sha: string | null;
  status: ResponseStatus;
  enforcement_level?: EnforcementLevel;
  freshness?: FreshnessInfo;
  sources?: string[];
  evidence_refs?: string[];
  error_code?: string | null;
  data: T;
}): UcgfResponseEnvelope<T> {
  return {
    request_id: `req_${randomUUID()}`,
    project_id: params.project_id,
    git_sha: params.git_sha,
    status: params.status,
    enforcement_level: params.enforcement_level ?? "ADVISORY_ONLY",
    freshness: params.freshness ?? { index_sha: params.git_sha, stale: false },
    sources: params.sources ?? [],
    evidence_refs: params.evidence_refs ?? [],
    error_code: params.error_code ?? null,
    data: params.data,
  };
}
