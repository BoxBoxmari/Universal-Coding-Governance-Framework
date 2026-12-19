# UCGF — Universal Coding Governance Framework (v1 + Phase 2)

Local-first, zero-auxiliary-LLM, deterministic intelligence and governance layer exposed through a compact **6-tool MCP facade** and a **CLI (`ucgf`)**.

## Requirements
- **Node.js >= 24.0.0** (uses built-in `node:sqlite` with WAL + FTS5; no native C++ build required on Windows)
- **Git**

## Architecture
- **Single Source of Truth:** Git + Markdown decisions/tasks in `.knowns/`
- **Local Memory & Neural Graph Store:** `.ucgf/ucgf.db` (SQLite 6-table schema + FTS5) inheriting deterministic functions from:
  - `mem0`: lifecycle (`add`, `update`, `invalidate`, `delete`, `delete_by_scope`), hash deduplication, `memory_history`, scope isolation
  - `graphiti`: `episodes`, bi-temporal `edges` (`valid_at` / `invalid_at`), `entity_key` supersession, `as_of` queries, Reciprocal Rank Fusion (RRF) with CodeGraph neighbor-hop proximity
  - `Memori`: `execution_events`, `listEvents`, `recallLastVerifiedState`, token-budgeted `buildContextPack`
  - `neural-memory`: typed `synapses`, Hebbian reinforcement (`link_synapse`), spreading activation (`mode: "associative"`), Ebbinghaus decay (`ucgf memory decay`)
- **Core Adapters & AST Engine:**
  - `my-pi` contract (`MyPiAdapter`): atomic writes with mandatory `expected_sha256` precondition + `redactSecrets`
  - `codegraph` contract (`CodeGraphAdapter` + `ts-ast-engine.ts`): **real TypeScript Compiler API AST parser** for TS/JS imports, symbols, and syntax diagnostics (line-based fallback for Python/Go/Rust), plus `probeExternalEngines()`
  - `knowns` contract (`KnownsAdapter`): frontmatter read/write, idempotent SQLite sync, multi-host MCP config generation, and `compileRules()` (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules/ucgf.mdc`, `.codex/ucgf.md`)
- **Governance Kernel:** fail-closed policy loader (`.ucgf/policy.json`), canonical path + symlink/traversal + sensitive path `ScopeGuard`, anti-downgrade `RiskClassifier`, hash-chained `AuditLogger`, native host pre-tool hooks (`.ucgf/hooks/pre-tool-guard.mjs`)
- **Diff-Bound Verifier:** runs whitelisted checks and binds `READY` / `BLOCKED` / `INCOMPLETE` / `ESCALATE` verdicts to SHA-256 of the workspace Git diff

## 6 MCP Tools
1. `ucgf_context_brief` — token-budgeted task, active decisions, matching failures, `entity_keys`, `symbol_overview`, `last_verified_state`, `recent_events`
2. `ucgf_impact_check` — dependency graph impact, risk profile, `symbols`, `lsp_diagnostics`
3. `ucgf_safe_write` — atomic SHA-256 guarded write inside workspace root
4. `ucgf_verify_gate` — diff-bound verification gate with evidence JSON
5. `ucgf_memory_recall` — modes: `rrf` (FTS5 + graph-hop + recency), `history`, `events`, `associative` (spreading activation)
6. `ucgf_memory_record` — actions: `add`, `update`, `invalidate`, `delete`, `delete_by_scope`, `link_synapse` (with automatic secret redaction)

## Quick Start (Windows / POSIX)
```powershell
npm install
npm run typecheck
npm run build
npm test
npm run test:offline

node dist/cli/index.js init
node dist/cli/index.js sync
node dist/cli/index.js compile-rules
node dist/cli/index.js connect --host all
node dist/cli/index.js install-hooks --host all
node dist/cli/index.js doctor
node dist/cli/index.js status
node dist/cli/index.js verify --profile STANDARD
```

## CLI Commands
| Command | Purpose |
|---|---|
| `ucgf init` | Create `.ucgf/policy.json` and `.ucgf/ucgf.db` |
| `ucgf sync` | Idempotently sync `.knowns/decisions/*.md` into SQLite |
| `ucgf compile-rules` | Generate synchronized `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/ucgf.mdc`, `.codex/ucgf.md` |
| `ucgf connect --host <all\|claude\|cursor\|codex\|opencode>` | Generate MCP config files |
| `ucgf install-hooks --host <all\|claude\|codex>` | Install Git `pre-commit` gate and native pre-tool guard hooks |
| `ucgf doctor` | Verify Node version, policy, SQLite integrity, Git/host hooks, external engines/AST mode, audit chain, enforcement level |
| `ucgf status` | Show project ID, Git SHA, Knowns counts, memory/synapse stats, last verified state |
| `ucgf verify [--profile <PROFILE>]` | Run diff-bound verification gate, save evidence JSON, log audit & event |
| `ucgf policy check` | Validate `.ucgf/policy.json` |
| `ucgf memory health` | Run SQLite integrity check and table stats |
| `ucgf memory decay` | Apply Ebbinghaus decay and prune weak synapses |
| `ucgf sbom [outDir]` | Generate CycloneDX 1.5 SBOM (`sbom.cdx.json`) and license audit (`license-audit.json`) |
| `ucgf bundle [outDir]` | Build offline Windows bundle with `install-ucgf.ps1`, SBOM, and SHA-256 `manifest.json` |
| `ucgf benchmark [outFile]` | Run 10-task local deterministic harness (Baseline vs. Treatment) |
| `ucgf backup [dir]` / `ucgf restore <file>` | Offline backup and restore of `.ucgf/ucgf.db` |
| `ucgf serve` | Start MCP server over stdio |

## Enforcement & Verification Boundaries
- UCGF reports `ADVISORY_ONLY` with no hooks, `ENFORCEMENT_PARTIAL` with partial hooks, and `HOST_ENFORCED` when Git `pre-commit`, Claude Code `PreToolUse`, and Codex `pre_tool_use` hooks are all installed. Host hooks still depend on host cooperation and do not replace OS sandboxing or CI branch protection.
- UCGF makes zero outbound network requests; context returned to a cloud-hosted Coding Agent is governed by that host's privacy boundary.
- External binaries (`my-pi-mcp`, `codegraph`, `knowns`, `tree-sitter`, LSP servers) are probed by `ucgf doctor` and are optional; TypeScript Compiler API AST parsing runs in-process when `typescript` is installed.
- Generated local configs (`.mcp.json`, `.cursor/mcp.json`, `opencode.json`, `.codex/config.toml`, `.ucgf/release/`) are intentionally left local/untracked or ignored per operator preference.
