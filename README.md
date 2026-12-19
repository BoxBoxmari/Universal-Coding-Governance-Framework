# UCGF — Universal Coding Governance Framework (v1 MVP)

Local-first, zero-auxiliary-LLM, deterministic intelligence and governance layer exposed through a compact **6-tool MCP facade** and a **CLI (`ucgf`)**.

## Requirements
- **Node.js >= 24.0.0** (uses built-in `node:sqlite` with WAL + FTS5; no native C++ build required on Windows)
- **Git**

## Architecture (v1 MVP)
- **Single Source of Truth:** Git + Markdown decisions/tasks in `.knowns/`
- **Local Memory & Trace Store:** `.ucgf/ucgf.db` (SQLite 5-table schema + FTS5) inheriting deterministic functions from:
  - `mem0`: lifecycle (`add`, `update`, `invalidate`, `delete`), hash deduplication, `memory_history`, scope isolation
  - `graphiti`: `episodes`, bi-temporal `edges` (`valid_at` / `invalid_at`), `entity_key` supersession, `as_of` queries, Reciprocal Rank Fusion (RRF)
  - `Memori`: `execution_events`, `recallLastVerifiedState`, token-budgeted `buildContextPack`
- **Core Adapters:**
  - `my-pi` contract (`MyPiAdapter`): atomic writes with mandatory `expected_sha256` precondition
  - `codegraph` contract (`CodeGraphAdapter`): local import dependency graph, `affected_tests`, freshness check
  - `knowns` contract (`KnownsAdapter`): frontmatter parsing, idempotent SQLite sync, multi-host MCP config generation
- **Governance Kernel:** fail-closed policy loader (`.ucgf/policy.json`), canonical path + symlink/traversal + sensitive path `ScopeGuard`, anti-downgrade `RiskClassifier`, hash-chained `AuditLogger`
- **Diff-Bound Verifier:** runs whitelisted checks and binds `READY` / `BLOCKED` / `INCOMPLETE` / `ESCALATE` verdicts to SHA-256 of the workspace Git diff

## 6 MCP Tools
1. `ucgf_context_brief`
2. `ucgf_impact_check`
3. `ucgf_safe_write`
4. `ucgf_verify_gate`
5. `ucgf_memory_recall`
6. `ucgf_memory_record`

## Quick Start (Windows / POSIX)
```powershell
npm install
npm run typecheck
npm run build
npm test
npm run test:offline

node dist/cli/index.js init
node dist/cli/index.js sync
node dist/cli/index.js connect --host all
node dist/cli/index.js install-hooks
node dist/cli/index.js doctor
node dist/cli/index.js status
node dist/cli/index.js verify --profile STANDARD
```

## CLI Commands
| Command | Purpose |
|---|---|
| `ucgf init` | Create `.ucgf/policy.json` and `.ucgf/ucgf.db` |
| `ucgf sync` | Idempotently sync `.knowns/decisions/*.md` into SQLite |
| `ucgf connect --host <all\|claude\|cursor\|codex\|opencode>` | Generate MCP config files |
| `ucgf install-hooks` | Install `.git/hooks/pre-commit` running `ucgf verify --profile STANDARD` |
| `ucgf doctor` | Verify Node version, policy, SQLite integrity, Git hook, audit chain, enforcement level |
| `ucgf status` | Show project ID, Git SHA, Knowns counts, memory stats, last verified state |
| `ucgf verify [--profile <PROFILE>]` | Run diff-bound verification gate and save evidence JSON |
| `ucgf policy check` | Validate `.ucgf/policy.json` |
| `ucgf memory health` | Run SQLite integrity check and table stats |
| `ucgf backup [dir]` / `ucgf restore <file>` | Offline backup and restore of `.ucgf/ucgf.db` |
| `ucgf serve` | Start MCP server over stdio |

## Enforcement Boundary
UCGF reports `ADVISORY_ONLY` when no host hook or Git hook is active, and `ENFORCEMENT_PARTIAL` when the Git pre-commit hook is installed. UCGF makes zero outbound network requests; however, any context returned to a cloud-hosted Coding Agent is governed by that host's own privacy boundary.
