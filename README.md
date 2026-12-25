# UCGF — Universal Coding Governance Framework

**A Local-First, Zero-Auxiliary-LLM, Deterministic Intelligence & Governance Layer for AI Coding Agents**

[![CI/CD Pipeline](https://github.com/BoxBoxmari/Universal-Coding-Governance-Framework/actions/workflows/ci.yml/badge.svg)](https://github.com/BoxBoxmari/Universal-Coding-Governance-Framework/actions/workflows/ci.yml)
[![Node.js](https://img.shields.io/badge/node-%3E%3D24.0.0-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![MCP Surface](https://img.shields.io/badge/MCP_Tools-6_Facade-6E56CF)](https://modelcontextprotocol.io/)
[![SQLite](https://img.shields.io/badge/SQLite-node%3Asqlite_%2B_FTS5-003B57?logo=sqlite&logoColor=white)](https://nodejs.org/api/sqlite.html)
[![Offline First](https://img.shields.io/badge/Egress-0_Outbound_Offline-16A34A)](#privacy--enforcement-boundaries)
[![SBOM](https://img.shields.io/badge/SBOM-CycloneDX_1.5_%7C_0_copyleft-0EA5E9)](#sbom--offline-windows-bundle)

UCGF gives AI Coding Agents (Claude Code, Codex, Cursor, OpenCode, or any MCP-compatible host) a single local governance and memory layer with **no auxiliary LLM**, **no cloud dependency**, **no embedding API**, and **no external vector or graph database**.

---

## Why UCGF

- **One compact MCP surface (6 tools):** Keeps agent context lean instead of exposing 40–60 fragmented tools.
- **Git as Single Source of Truth (optional for `.knowns/`):** Architecture decisions, specs, and tasks stay readable in `.knowns/` Markdown (ignored by default in this repo's `.gitignore` — remove `.knowns/` from `.gitignore` if you want PR-reviewed decisions); SQLite (`.ucgf/ucgf.db`) stores derived indexes, history, temporal edges, synapses, and execution traces.
- **Zero-LLM Deterministic Engine:** Runs entirely on Node.js `>=24.0.0` built-in `node:sqlite` (WAL + FTS5), TypeScript Compiler API AST parsing, SHA-256 preconditions, and Reciprocal Rank Fusion (RRF).
- **Evidence-Gated Decisions:** `ucgf_verify_gate` binds every `READY` / `BLOCKED` / `INCOMPLETE` / `ESCALATE` verdict to the exact SHA-256 hash of the workspace Git diff.
- **Honest Enforcement Boundaries:** Static config files never prove enforcement. `ucgf doctor` reports `ADVISORY_ONLY` with no hooks and `ENFORCEMENT_PARTIAL` when local Git or host hooks are configured (`host_enforcement_verified: false` until dynamically verified by the host).

---

## Architecture

```mermaid
flowchart TD
    A["AI Coding Agents (Claude Code | Codex | Cursor | OpenCode)"] -->|stdio MCP| B["UCGF Facade MCP Gateway (6 Tools)"]
    B --> C["Governance Kernel\n(Policy | RiskClassifier | ScopeGuard | AuditLogger | HostHooks)"]
    C --> D["MyPiAdapter\n(SHA-256 Atomic Write + Secret Redaction)"]
    C --> E["CodeGraphAdapter\n(TS Compiler API AST + Multi-Lang Symbols)"]
    C --> F["KnownsAdapter\n(Markdown Sync + Multi-Host Rule Compiler)"]
    C --> G["MemoryStore (SQLite WAL + FTS5)\n(mem0 + graphiti + Memori + neural-memory)"]
    C --> H["Diff-Bound Verifier\n(Whitelisted Checks + diff_sha256)"]
```

### Capability Inheritance Matrix

| Source Concept | What UCGF Implements (Zero-LLM, Deterministic) | Excluded Runtime |
|---|---|---|
| `my-pi` | Atomic writes with `expected_sha256` precondition, `ScopeGuard`, `redactSecrets` | External daemon |
| `codegraph` | Dependency graph, transitive impact, affected tests, **TS Compiler API AST** + Py/Go/Rust symbol extraction | External binary |
| `knowns` | `.knowns/{tasks,specs,decisions}` read/write, idempotent sync, `compileRules()`, multi-host MCP config generator | — |
| `mem0` | `add`, `update`, `invalidate`, `delete`, `delete_by_scope`, hash deduplication, `memory_history`, scope isolation | Python / Qdrant / LLM |
| `graphiti` | `episodes`, bi-temporal `edges` (`valid_at`/`invalid_at`), `entity_key` supersession, `as_of`, RRF with graph-hop proximity | Neo4j / FalkorDB / LLM |
| `Memori` | `execution_events`, `listEvents`, `recallLastVerifiedState`, token-budgeted `buildContextPack` | LLM auto-summary |
| `neural-memory` | Typed `synapses`, Hebbian reinforcement (`link_synapse`), spreading activation (`mode: "associative"`), Ebbinghaus decay | Python subprocess |

---

## MCP Tool Surface (6 Tools)

| Tool | Purpose |
|---|---|
| `ucgf_context_brief` | Token-budgeted task, active decisions, matching failure signatures, `entity_keys`, `symbol_overview`, `last_verified_state`, `recent_events` |
| `ucgf_impact_check` | Dependency impact (`direct_dependents`, `transitive_dependents`, `affected_tests`), `risk_profile`, `ast_engine`, `symbols`, `lsp_diagnostics` |
| `ucgf_safe_write` | Canonicalized, symlink-checked, SHA-256 guarded atomic write inside workspace root |
| `ucgf_verify_gate` | Runs whitelisted checks and saves diff-bound evidence JSON (`READY` / `BLOCKED` / `INCOMPLETE` / `ESCALATE`) |
| `ucgf_memory_recall` | Modes: `rrf` (FTS5 + graph-hop + recency), `history`, `events`, `associative` (spreading activation) |
| `ucgf_memory_record` | Actions: `add`, `update`, `invalidate`, `delete`, `delete_by_scope`, `link_synapse` (with automatic secret redaction) |

---

## Requirements

- **Node.js `>= 24.0.0`** (uses built-in `node:sqlite` with WAL + FTS5; no native C++ compilation required on Windows)
- **Git**

---

## Quick Start

```powershell
# 1. Install, typecheck, build, and run unit + offline tests
npm install
npm run typecheck
npm run build
npm test
npm run test:offline

# 2. Initialize UCGF in a repository
node dist/cli/index.js init
node dist/cli/index.js sync
node dist/cli/index.js compile-rules
node dist/cli/index.js connect --host all
node dist/cli/index.js install-hooks --host all

# 3. Verify environment & run the diff-bound gate
node dist/cli/index.js doctor
node dist/cli/index.js status
node dist/cli/index.js verify --profile STANDARD
```

---

## CLI Reference

| Command | Description |
|---|---|
| `ucgf init` | Initialize `.ucgf/policy.json` and `.ucgf/ucgf.db` |
| `ucgf sync` | Idempotently sync `.knowns/decisions/*.md` into SQLite |
| `ucgf compile-rules` | Generate `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/ucgf.mdc`, `.codex/ucgf.md` |
| `ucgf connect --host <all\|claude\|cursor\|codex\|opencode>` | Generate stdio MCP configs for supported hosts |
| `ucgf install-hooks --host <all\|claude\|codex>` | Install Git `pre-commit` gate and native fail-closed pre-tool guard hooks |
| `ucgf doctor` | Audit Node version, policy, SQLite integrity, Git/host hooks, external engine binaries, audit hash-chain, enforcement level |
| `ucgf status` | Show project ID, Git SHA, Knowns counts, memory/synapse stats, last verified state |
| `ucgf verify [--profile <PROFILE>]` | Run diff-bound verification gate, save evidence JSON, log audit & event |
| `ucgf ci-verify --base <ref> [--prepare <cmd>] [--profile <PROFILE>]` | Re-check committed changes since the merge base against the **base branch's** policy (for CI; see [Server-side re-check](#server-side-re-check-roadmap-16-phase-1)) |
| `ucgf policy check` | Validate `.ucgf/policy.json` |
| `ucgf memory health` | Check SQLite integrity and table statistics |
| `ucgf memory decay` | Apply Ebbinghaus decay and prune weak synapses |
| `ucgf sbom [outDir]` | Generate CycloneDX 1.5 SBOM (`sbom.cdx.json`) and license audit (`license-audit.json`) |
| `ucgf bundle [outDir]` | Build offline Windows bundle with `install-ucgf.ps1`, SBOM, and SHA-256 `manifest.json` |
| `ucgf benchmark [outFile]` | Run 10-task deterministic local harness (`T01`–`T10`) |
| `ucgf stress [outFile]` | Run 6-phase stress test (SQLite, RRF, neural-memory, audit chain, AST, guarded writes) |
| `ucgf uat [outFile]` | Run A/B scenario harness (4 UCGF-arm scenarios; baseline `NOT_MEASURED`) and full CLI + MCP stdio UAT (13 checks) |
| `ucgf redteam [outFile]` | Run 25-attack security suite across traversal, symlinks, injection, isolation, and hooks |
| `ucgf backup [dir]` / `ucgf restore <file>` | Offline backup and restore of `.ucgf/ucgf.db` |
| `ucgf serve` | Start MCP server over stdio |

---

## Verification Metrics

Measured locally on Node.js `v26.15.1` (Windows):

| Suite | Result | Key Metrics |
|---|---|---|
| Unit / Contract / E2E (`npm test`) | **77/77 PASS** | Covers kernel, SQLite, adapters, AST, verifier, offline, MCP stdio, SBOM, benchmark, POST-001..004, issue #1–#15, post-#17 gap, Phase 0 trust-boundary and Phase 1 CI re-check scenarios |
| Offline Zero-Egress (`npm run test:offline`) | **PASS** | `0` outbound attempts across `fetch`, `http`, `https`, `net`, `dns` |
| Stress Test (`npm run stress`) | **6/6 PASS** | `7.84s` total, `93.16 MB` peak RSS, `27.13 MB` heap used |
| ↳ `sqlite_memory_write_fts` | 400 ops | `122.6 ops/s`, p50 `7.75ms`, p95 `12.44ms`, `integrity=ok` |
| ↳ `sqlite_rrf_recall` | 200 ops | `373.1 ops/s`, p50 `2.28ms`, p95 `4.90ms` |
| ↳ `neural_synapse_and_activation` | 300 ops | `212.8 ops/s`, p50 `3.12ms`, p95 `5.63ms` |
| ↳ `events_and_audit_hash_chain` | 500 ops | `262.4 ops/s`, p50 `3.55ms`, p95 `5.40ms`, 300/300 hash-chain valid |
| ↳ `codegraph_ast_60_modules` | 60 ops | `280.5 ops/s`, index `213.3ms`, query p95 `0.011ms` |
| ↳ `mypi_guarded_writes` | 100 ops | `263.1 ops/s`, p95 `4.75ms`, 20/20 stale-hash writes rejected |
| A/B & UAT (`npm run uat`) | **4/4 UCGF arm · 13/13 UAT** | Baseline not executed (`NOT_MEASURED`); live CLI + live MCP stdio lifecycle |
| Benchmark (`npm run benchmark`) | **10/10 PASS** | Local deterministic harness (`p50: 1.09ms`, `p95: 196.79ms`, `total: 328.19ms`) |

> **Scope note:** The 10-task benchmark executes a local deterministic harness (`external_host_runs: "NOT_EXECUTED_REQUIRES_HOST_ACCOUNT"`, `baseline_status: "NOT_MEASURED"`). No baseline agent was executed, so the report omits a `baseline_pass_rate`; only the UCGF treatment arm is measured. Live token/pass-rate comparisons inside commercial Claude Code / Cursor / Codex UI sessions are not included in those numbers.
>
> **Cross-platform verification:** the CI workflow runs `verify-and-package` on Windows (including the offline bundle) and `verify-cross-platform` on Ubuntu and macOS; every job runs typecheck, tests, offline checks, stress, UAT, red team, benchmark, SBOM, policy init, and the verify gate. README badges are limited to CI status and static descriptors rather than hardcoded local pass counts.

---

## Security & Red Team Verification

`npm run security:redteam` executes **25 attack vectors**:
- **Result:** `25/25 blocked` (`block_rate: 1.0`, `bypassed_count: 0`).
- **Real finding caught & patched during Blue Team hardening:** `RT-17` — the generated `.ucgf/hooks/pre-tool-guard.mjs` originally exited `0` (fail-open) on malformed JSON. Patched to fail-closed (`exit 2`), plus null-byte blocking and `fs.realpathSync` symlink escape protection.
- **Vectors tested:** Path traversal (`../`, `..\`, null byte, absolute path), sensitive paths (`.env`, `.ENV`, `.pem`, `.KEY`, `.git/config`, `.git/hooks`, `.ssh`), symlink/junction escape, blind overwrite, SQL/FTS5 injection, cross-project isolation (read/update/invalidate/delete/history/associative), command injection in `verify_gate`, risk downgrade attempts, audit log tampering, secret redaction (`api_key`, `sk-`, `ghp_`), and native host hook bypass attempts.

---

## SBOM & Offline Windows Bundle

```powershell
npm run sbom    # Generates .ucgf/release/sbom.cdx.json & license-audit.json
npm run bundle  # Generates .ucgf/release/ucgf-windows-offline/ + install-ucgf.ps1 + manifest.json
```

- **Audited dependencies (`npm run sbom`):** `98` packages (`96` runtime, `2` dev) — **0 copyleft**, **0 unknown licenses** (`MIT: 87`, `ISC: 7`, `BSD-3-Clause: 2`, `BSD-2-Clause: 1`, `Apache-2.0: 1`).
- **Offline bundle (`npm run bundle`):** `3,756` files packaged with SHA-256 checksums in `manifest.json` and a PowerShell installer (`install-ucgf.ps1`) enforcing `Node.js >= 24.0.0`.

---

## Privacy & Enforcement Boundaries

- **Zero outbound egress (unit-verified):** UCGF's core modules never call external LLM APIs, cloud storage, or telemetry endpoints, and `npm run test:offline` blocks `fetch`/`http`/`https`/`net`/`dns`. OS-level egress blocking for arbitrary project verification commands is not yet sandboxed.
- **Enforcement honesty:**
  - `ADVISORY_ONLY` — no Git hook or host hook installed.
  - `ENFORCEMENT_PARTIAL` — Git `pre-commit` hook or local host hook configs are installed (`host_enforcement_verified: false`). Host hooks still depend on host cooperation, and `git commit --no-verify` bypasses local Git hooks.
  - `HOST_ENFORCED` — reserved for dynamically verified host enforcement (not claimed from static file presence alone).
- **Trust boundary (threat model, roadmap #16):** STANDARD and below guard against a careless agent, so a local verdict is enough. HIGH_RISK and CRITICAL assume the agent may be hijacked, and an agent with shell access running as the same OS user can reach every local artifact UCGF relies on. Local verdicts and `ucgf_safe_write` results for those profiles therefore carry `"enforcement": "advisory-local"` (others carry `"local"`), and `ucgf doctor` lists them under `trust_boundary.advisory_local_profiles` with a warning. An `advisory-local` result is not an approval; it counts only after re-verification by an anchor outside the workspace (Phase 1: a GitHub Action that reads policy from the base branch).
- **Task-attestation boundary:** a HIGH_RISK/CRITICAL write gate accepts only a task with an explicit `status: approved` frontmatter entry in `.knowns/tasks/*.md` (missing status defaults to `draft`), together with a revision-bound `ucgf_impact_check`. This is friction plus an audit trail, not a cryptographic approval: an actor who can write into `.knowns/` (or run raw shell) can self-attest a task. That is why these results are labelled `advisory-local` rather than treated as a security boundary.
- **Host guard limits:** the pre-tool guard is a denylist. It blocks protected paths (the governance floor below, including `.github/**`) when they appear in a tool's path arguments or literally in a shell command, but it cannot see a path computed at runtime (for example decoded from base64 or assembled from variables). CI definitions are protected for real only on the server side: an agent push token without the `workflow` permission (GitHub then rejects pushes that change `.github/workflows`), CODEOWNERS plus branch protection on `.github/**`, and a check that does not trust workflow or policy files taken from the pull request itself (a `pull_request` run uses the PR's own workflow file). These land with Phase 1.
- **Governance floor:** `.git/**`, `.ucgf/**`, `.knowns/tasks/**`, `.claude/**`, `.codex/**`, `.cursor/**`, `.github/**`, `.mcp.json`, `opencode.json(c)`, `AGENTS.md` and `CLAUDE.md` are refused by `ucgf_safe_write` even if `.ucgf/policy.json` omits them (policies written before #17 do). `ucgf doctor` lists floor entries missing from the policy file and flags an outdated `.ucgf/hooks/pre-tool-guard.mjs`; re-run `ucgf install-hooks` after upgrading.
- **Audit checkpoint recovery:** a missing, corrupt or out-of-sync `audit-head.json` makes `verifyChain` invalid and is no longer re-anchored by the next append. Recovery is explicit: `ucgf audit reanchor --reason "<why>"` checks the hash links, appends an `audit_reanchored` entry and anchors the checkpoint to it. The host guard blocks the literal `audit reanchor` command, but this is a denylist, not an authentication boundary; auditors should review `audit_reanchored` entries and use an external anchor for stronger guarantees. An actor who deletes both the log and the checkpoint still produces an empty, valid chain; detecting that needs an anchor outside the workspace (roadmap #16, Phase 1).
- **Policy lifecycle:** `.ucgf/policy.json` is loaded once when the MCP server starts. Editing the policy while a server is running is fail-closed: authorization/verification/impact tools return `POLICY_CHANGED_REQUIRES_RESTART` until the MCP server is restarted, and the verify gate re-checks the policy hash both before running checks and after computing the evidence fingerprint — so a `READY` verdict can never be produced from a stale in-memory policy while binding evidence to a fresh policy hash.
- **Snapshot digest scope:** untracked-file coverage in the diff-bound digest requires a Git repository (only `HEAD`, policy hash, status and diffs are bound otherwise). Whole-workspace binding outside a Git repo is not claimed.
- **Concurrency note:** SQLite runs in `WAL` mode. Multi-process stress testing with 10–20 concurrent MCP stdio writers sharing a single `ucgf.db` has not yet been benchmarked.

---

## CI/CD Pipeline

[`.github/workflows/ci.yml`](./.github/workflows/ci.yml) runs `verify-and-package` on `windows-latest` and `verify-cross-platform` on `ubuntu-latest` and `macos-latest` (Node.js 24) for every push to `main`/`master` and every pull request:
`npm ci` → `typecheck` → `build` → `test` → `test:offline` → `stress` → `uat` → `security:redteam` → `benchmark` → `sbom` → `bundle` (Windows only) → `verify --profile STANDARD` → upload release & audit artifacts.

---

## Server-side re-check (roadmap #16, Phase 1)

A local verdict for HIGH_RISK/CRITICAL is `advisory-local`: an agent with shell access can rewrite `.ucgf/policy.json` or self-approve a task. `ucgf ci-verify` is the re-check that runs outside the agent's reach. It never reads the PR's own policy, task approvals or evidence:

- the policy comes from the merge base (`git show <merge-base>:.ucgf/policy.json`), or the default policy if the base has none;
- the changed set is every committed path in `git diff <merge-base>..HEAD` (including paths that a local snapshot ignores, such as a force-added `.ucgf/hooks/*`), and only the base policy's commands run;
- a PR that changes a governance path ends in `ESCALATE` with `governance_paths_changed_requires_owner`. Governance paths are the governance floor, the base policy's `sensitive_paths` (matched on the full path or the basename, as `ScopeGuard` does), and the files that decide what the base policy's commands execute (`package.json` and lockfiles when a command runs npm, pnpm or yarn; `Makefile` when it runs make). The requirement is reported even when a failing check decides the verdict;
- a dirty work tree, an unknown base, an invalid base policy, or a check that edits committed files ends in `INCOMPLETE`; nothing runs without a valid base policy. A failing `--prepare` command ends in `BLOCKED`.

Exit code is `0` only for `READY`. Output carries `"enforcement": "server-recheck"`.

The re-check is only an anchor if the code that runs it does not come from the PR, and if no PR code runs before it starts. Build UCGF from the base branch (or install a pinned release), and let `ci-verify --prepare` run the PR's install and build: by then the trusted code is already loaded, so a PR script that overwrites files on disk cannot change the verdict. Example job for this repository (`pull_request` runs the PR's own copy of the workflow file, so this file must itself be protected by CODEOWNERS, an agent token without the `workflows` permission, and a ruleset that requires the `ucgf-recheck` check from GitHub Actions):

```yaml
name: UCGF re-check
on:
  pull_request:
permissions:
  contents: read
jobs:
  ucgf-recheck:
    runs-on: ubuntu-latest
    steps:
      - name: Check out the base branch (trusted UCGF build)
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: ucgf-base
          persist-credentials: false
      - name: Check out the pull request
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          path: pr
          fetch-depth: 0 # full history, so the base commit is already present
          persist-credentials: false
      - uses: actions/setup-node@v4
        with:
          node-version: "24"
      - name: Build UCGF from the base branch
        working-directory: ucgf-base
        run: npm ci && npm run build
      - name: Re-check against the base branch policy
        working-directory: pr
        run: |
          node ../ucgf-base/dist/cli/index.js ci-verify \
            --base ${{ github.event.pull_request.base.sha }} \
            --prepare "npm ci && npm run build" > "$RUNNER_TEMP/ucgf-recheck.json" || status=$?
          cat "$RUNNER_TEMP/ucgf-recheck.json"
          # Fail closed even if the base build predates ci-verify.
          jq -e '.enforcement == "server-recheck" and .verdict == "READY"' "$RUNNER_TEMP/ucgf-recheck.json" > /dev/null
          exit "${status:-0}"
```

Build output and `node_modules` must be git-ignored, or the work tree is not clean. PRs that touch governance paths, including this workflow, need the owner to merge them (code-owner review or the owner's pull-request bypass).

What this does not cover: the commands still execute the PR's own source and tests. A PR can weaken a test or change code that a check exercises; that is what review is for. The job runs with a read-only token and no secrets, so PR code that runs during the checks cannot push or read anything private.

---

## License

Licensed under the [MIT License](./LICENSE).
