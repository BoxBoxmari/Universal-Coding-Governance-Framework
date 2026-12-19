import { z } from "zod";
import { MemoryKindSchema, MemoryScopeSchema, RiskProfileSchema } from "./types.js";

export const ContextBriefInputSchema = z.object({
  task_id: z.string().optional(),
  query: z.string().optional(),
  target_files: z.array(z.string()).optional(),
  budget_tokens: z.number().int().min(100).max(16000).optional(),
});
export type ContextBriefInput = z.infer<typeof ContextBriefInputSchema>;

export const ImpactCheckInputSchema = z.object({
  targets: z.array(z.string()).min(1),
  depth: z.number().int().min(1).max(4).optional(),
});
export type ImpactCheckInput = z.infer<typeof ImpactCheckInputSchema>;

export const SafeWriteInputSchema = z.object({
  path: z.string().min(1),
  content: z.string(),
  expected_sha256: z.string().optional(),
  create_only: z.boolean().optional(),
  task_id: z.string().optional(),
});
export type SafeWriteInput = z.infer<typeof SafeWriteInputSchema>;

export const VerifyGateInputSchema = z.object({
  task_id: z.string().optional(),
  risk_profile: RiskProfileSchema.optional(),
  checks: z.array(z.string()).optional(),
});
export type VerifyGateInput = z.infer<typeof VerifyGateInputSchema>;

export const MemoryRecallInputSchema = z.object({
  mode: z.enum(["rrf", "history", "events", "associative"]).optional(),
  query: z.string().optional(),
  scope: MemoryScopeSchema.optional(),
  entity_key: z.string().optional(),
  file_path: z.string().optional(),
  error_sig: z.string().optional(),
  as_of: z.string().optional(),
  memory_id: z.string().optional(),
  task_id: z.string().optional(),
  seed_ids: z.array(z.string()).optional(),
  max_hops: z.number().int().min(1).max(3).optional(),
  limit: z.number().int().min(1).max(50).optional(),
});
export type MemoryRecallInput = z.infer<typeof MemoryRecallInputSchema>;

export const SynapseTypeSchema = z.enum([
  "causes",
  "fixes",
  "relates_to",
  "supersedes",
  "co_edited",
  "depends_on",
]);

export const MemoryRecordInputSchema = z.object({
  action: z.enum([
    "add",
    "update",
    "invalidate",
    "delete",
    "delete_by_scope",
    "link_synapse",
  ]),
  id: z.string().optional(),
  scope: MemoryScopeSchema.default("project"),
  kind: MemoryKindSchema.default("decision"),
  entity_key: z.string().min(1),
  content: z.string().optional(),
  source_ref: z.string().min(1),
  files: z.array(z.string()).optional(),
  error_sig: z.string().optional(),
  reason: z.string().optional(),
  valid_at: z.string().optional(),
  src_memory_id: z.string().optional(),
  dst_memory_id: z.string().optional(),
  synapse_type: SynapseTypeSchema.optional(),
  weight: z.number().min(0.05).max(1.0).optional(),
});
export type MemoryRecordInput = z.infer<typeof MemoryRecordInputSchema>;
