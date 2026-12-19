# PROJECT BRIEF
# UCGF — Universal Coding Governance Framework
**A Local-First, Zero-Cost, Model-Agnostic Intelligence & Governance Layer for AI Coding Agents**

**Phiên bản:** 1.0 — Initial Product & Technical Brief  
**Ngày:** 19/12/2026  
**Trạng thái:** Proposed Architecture / Not Yet Implemented  
**Loại tài liệu:** Product Vision · Business Requirements · Technical Architecture · Implementation Roadmap

---

## 1. Executive Summary

### 1.1. Ý tưởng cốt lõi

UCGF (Universal Coding Governance Framework) là một framework mã nguồn mở hoạt động cục bộ, được thiết kế để cung cấp cho mọi nền tảng AI Coding Agent hỗ trợ Model Context Protocol (MCP) một hệ thống thống nhất về:

- Code Intelligence — hiểu cấu trúc, logic, dependencies và tác động thay đổi mã nguồn.
- Persistent Memory — ghi nhớ thông tin, kinh nghiệm, lỗi, quyết định và tiến độ xuyên phiên làm việc.
- Project Knowledge Management — quản trị tài liệu, specifications, tasks, architectural decisions và coding conventions.
- Context Engineering — truy xuất chính xác ngữ cảnh cần thiết cho từng tác vụ.
- Coding Governance — áp dụng các chính sách phát triển phần mềm thống nhất.
- Evidence-Based Verification — kiểm tra chất lượng và tính đúng đắn của kết quả bằng bằng chứng thực thi.
- Cross-Platform Interoperability — duy trì cùng một nền tảng tri thức và chính sách khi thay đổi Coding Agent.

Framework kết hợp các năng lực phù hợp từ bảy dự án mã nguồn mở, đồng thời xây dựng những thành phần điều phối và kiểm soát còn thiếu.

**UCGF không phải một Coding Agent mới và không phải một LLM.** Nó là lớp hạ tầng độc lập hỗ trợ các Coding Agent hiện có thực hiện công việc nhất quán, có kiểm soát và có khả năng học hỏi từ lịch sử dự án.

### 1.2. Product Vision

> Establish a universal, local-first governance and intelligence foundation that enables any compatible AI Coding Agent to understand software projects, retain validated knowledge, execute changes under consistent policies, and demonstrate evidence of correctness without requiring additional LLMs or external cloud services.

### 1.3. Product Mission

Giảm thiểu các vấn đề cố hữu của AI-assisted software development:

1. Coding Agent mất bối cảnh sau mỗi phiên làm việc.
2. AI lặp lại những lỗi hoặc quyết định đã từng được xử lý.
3. AI thay đổi code mà chưa hiểu các dependencies liên quan.
4. Coding conventions và architectural decisions không được tuân thủ nhất quán.
5. Code review dựa nhiều vào nhận định chủ quan của LLM.
6. Các vòng lặp review–fix–review kéo dài mà không có tiêu chí dừng rõ ràng.
7. Knowledge bị phân mảnh giữa các Coding Agent và repository.
8. Công cụ memory bổ sung chi phí hoặc phụ thuộc dịch vụ bên ngoài.
9. Thiếu bằng chứng có thể kiểm tra trước khi chấp nhận thay đổi.
10. Việc chuyển đổi Coding Agent khiến người dùng phải thiết lập lại hệ thống ngữ cảnh.

### 1.4. Định nghĩa thành công

UCGF thành công khi một Coding Agent được tích hợp có thể:

- Tiếp cận đúng project context mà không cần người dùng giải thích lại nhiều lần.
- Nhận biết các quyết định kiến trúc đang có hiệu lực.
- Khai thác lịch sử lỗi và kinh nghiệm đã được xác nhận.
- Phân tích tác động của thay đổi trước khi chỉnh sửa mã nguồn.
- Tuân thủ chính sách tại những điểm kiểm soát mà framework có thẩm quyền thực thi.
- Hoàn thành các quality gates đã được xác định.
- Lưu lại bằng chứng và knowledge có giá trị cho những phiên sau.

Các lợi ích về năng suất, chất lượng và chi phí phải được đánh giá qua benchmark, không mặc định được bảo đảm.

---

## 2. Problem Statement

### 2.1. Current-State Problems

Các nền tảng Coding Agent hiện nay có khả năng lập trình đáng kể nhưng vẫn gặp các vấn đề về quản lý ngữ cảnh, duy trì tri thức và kiểm soát chất lượng.

**Context Fragmentation**

Thông tin dự án nằm phân tán trong Git, tài liệu, codebase, MCP servers, conversations, IDE và các hệ thống memory khác nhau.

**Session Discontinuity**

Context window và lịch sử tương tác của agent không phải một nguồn trí nhớ bền vững đáng tin cậy.

**Uncontrolled Code Modification**

Agent có thể chỉnh sửa một thành phần mà không xác định đầy đủ các ảnh hưởng liên quan.

**Inconsistent Engineering Standards**

Cùng một project có thể được xử lý theo những quy tắc khác nhau tùy Coding Agent, phiên làm việc hoặc model.

**Unbounded Review Loops**

LLM reviewers liên tục đưa ra đề xuất mới mà không phân biệt lỗi thực tế, rủi ro chưa được chứng minh và cải tiến tùy chọn.

**Memory Reliability Problems**

Memory có thể trùng lặp, lỗi thời, thiếu nguồn gốc hoặc xung đột với các quyết định kiến trúc mới.

**Tooling Dependency**

Nhiều giải pháp memory và knowledge graph yêu cầu API, inference service, embedding model hoặc dịch vụ cloud riêng.

### 2.2. Root Cause Hypothesis

Vấn đề không đơn thuần đến từ chất lượng mô hình AI.

Một nguyên nhân mang tính hệ thống là các Coding Agent thường thiếu một lớp hạ tầng dùng chung có khả năng:

- Quản trị trạng thái và tri thức dự án.
- Cung cấp context có nguồn gốc và độ tin cậy rõ ràng.
- Kiểm soát những thao tác làm thay đổi hệ thống.
- Đánh giá kết quả theo yêu cầu và bằng chứng.
- Duy trì kiến thức và quyết định xuyên phiên làm việc.

Đây là giả thuyết thiết kế cần được kiểm chứng bằng thử nghiệm so sánh.

---

## 3. Target Users & Use Cases

### 3.1. Primary Users

**Individual Developers**

Lập trình viên sử dụng một hoặc nhiều Coding Agent và muốn có trí nhớ dự án thống nhất, giảm thao tác lặp lại.

**AI-Assisted Software Engineering Teams**

Nhóm phát triển muốn áp dụng cùng coding standards, project context và quality gates cho nhiều thành viên.

**AI Coding Power Users**

Người sử dụng song song Claude Code, Codex, Cursor, OpenCode hoặc các agent khác nhau trong cùng codebase.

**Technical Architects & Engineering Leads**

Người chịu trách nhiệm quản trị kiến trúc, dependencies, thay đổi hệ thống và chất lượng phần mềm.

### 3.2. Priority Use Cases

| ID | Use Case | Expected Outcome |
|---|---|---|
| UC-01 | Start a new coding session | Phục hồi context chính xác |
| UC-02 | Understand an unfamiliar repository | Hiểu cấu trúc và các thành phần liên quan |
| UC-03 | Implement a new feature | Triển khai theo requirements và conventions |
| UC-04 | Fix an existing bug | Sử dụng bằng chứng và lịch sử lỗi |
| UC-05 | Refactor code | Xác định phạm vi và nguy cơ regression |
| UC-06 | Perform code review | Phân biệt verified defects và suggestions |
| UC-07 | Resume interrupted work | Tiếp tục từ trạng thái có thể kiểm tra |
| UC-08 | Switch Coding Agents | Tái sử dụng project knowledge |
| UC-09 | Review an architectural change | Đối chiếu với decisions và dependencies |
| UC-10 | Validate task completion | Đánh giá acceptance criteria và test results |

---

## 4. Non-Negotiable Product Requirements

### NFR-01 — Local-First

Toàn bộ dữ liệu UCGF, chỉ mục mã nguồn, memory, policy và verification evidence phải có khả năng được xử lý và lưu trữ trên máy cục bộ.

### NFR-02 — No Auxiliary LLM

UCGF không được tự khởi chạy hoặc gọi bất kỳ LLM bổ sung nào, kể cả mô hình chạy local, trong cấu hình chuẩn.

Toàn bộ chức năng bắt buộc phải thực hiện được bằng deterministic algorithms, parsers, database queries, graph algorithms, Git và công cụ lập trình truyền thống.

### NFR-03 — Zero External Data Transmission

Ở chế độ vận hành offline:

- Không gọi external LLM API.
- Không gửi memory hoặc code đến cloud.
- Không gửi telemetry.
- Không cloud synchronization.
- Không tự động tải model hoặc dependency.
- Không có remote fallback.

Các yêu cầu này phải được kiểm chứng bằng network tests và cơ chế hạn chế outbound access của hệ điều hành.

### NFR-04 — Free Core Functionality

Toàn bộ chức năng cốt lõi phải hoạt động mà không yêu cầu:

- Paid API key.
- Subscription.
- Commercial memory service.
- Paid embedding service.
- Premium feature license.

Chi phí phần cứng, thời gian phát triển và chi phí của Coding Agent gốc không được tính là miễn phí.

### NFR-05 — Platform-Agnostic

Hệ thống phải cung cấp một MCP interface chuẩn, không phụ thuộc trực tiếp vào một Coding Agent cụ thể.

Các tích hợp chuyên biệt được thực hiện thông qua platform adapters.

### NFR-06 — Deterministic Governance

Quyết định cấp quyền, điều kiện kiểm thử, kiểm tra policy và release gates phải được thực hiện bằng các quy tắc có thể kiểm tra, không phụ thuộc vào việc một LLM nhận xét rằng thao tác đó an toàn.

### NFR-07 — Auditable & Reproducible

Mọi kết luận `READY` phải có thể truy vết đến revision, acceptance criteria, công cụ kiểm tra, kết quả thực thi và policy áp dụng.

### NFR-08 — Graceful Degradation

Khi một engine không khả dụng, framework phải thông báo rõ năng lực bị mất và kết quả không còn đầy đủ.

Không được tự động xem việc kiểm tra không thực hiện được là kiểm tra thành công.

### NFR-09 — Privacy Scope Isolation

Memory, source context và project knowledge phải được phân vùng theo quyền truy cập, không được tự động chia sẻ dữ liệu giữa các project hoặc người dùng.

### NFR-10 — No Silent Enforcement Claims

Framework không được tuyên bố một rule là mandatory nếu không tồn tại điểm kiểm soát thực sự có khả năng chặn hành động tương ứng.

---

## 5. Open-Source Foundation

UCGF sẽ nghiên cứu và tích hợp năng lực từ bảy dự án sau.

| Repository | Target Capability | Integration Strategy |
|---|---|---|
| [my-pi](https://github.com/BoxBoxmari/my-pi) | Safe filesystem operations, AST, LSP, Git | Direct adapter |
| [CodeGraph](https://github.com/colbymchenry/codegraph) | Structural code intelligence, dependency graph | Direct adapter |
| [Knowns](https://github.com/knowns-dev/knowns) | Project knowledge, tasks, specs, decisions | Direct adapter |
| [NeuralMemory](https://github.com/nhadaututtheky/neural-memory) | Associative memory, spreading activation | Free-tier adapter |
| [Mem0](https://github.com/mem0ai/mem0) | Memory lifecycle, semantic memory concepts | Selective reuse / design reference |
| [Graphiti](https://github.com/getzep/graphiti) | Temporal knowledge graph concepts | Offline adaptation / design reference |
| [Memori](https://github.com/MemoriLabs/Memori) | Execution and agent experience memory concepts | Selective reuse / design reference |

### Integration Principles

UCGF không bắt buộc phải tái triển khai mọi tính năng của các dự án trên.

Mỗi thành phần sẽ trải qua capability audit để xác định:

1. Chức năng có đáp ứng trực tiếp yêu cầu sản phẩm không?
2. Có hoạt động hoàn toàn offline không?
3. Có yêu cầu mô hình AI bổ sung không?
4. Có phụ thuộc dịch vụ cloud hoặc commercial licensing không?
5. Có cần engine khác để cung cấp cùng năng lực không?
6. Có thể tích hợp mà không làm suy yếu bảo mật không?
7. Có mang lại lợi ích đo lường được so với giải pháp đơn giản hơn không?

Các thành phần trùng lặp phải được hợp nhất ở lớp capability, thay vì duy trì nhiều cơ chế cùng thực hiện một thao tác.

---

## 6. Proposed Technical Architecture

### 6.1. Architecture Pattern

**Modular Monolith Control Plane + Pluggable Local Engines**

Một MCP Gateway và Governance Kernel chịu trách nhiệm điều phối chính sách và công cụ. Những engine độc lập chỉ được sử dụng theo nhu cầu.

```text
AI CODING PLATFORMS
Claude Code | Codex | Cursor | OpenCode | Other Hosts
                         |
                         v
                 MCP INTERFACE
                         |
                         v
+------------------------------------------------+
|              UCGF GOVERNANCE KERNEL            |
|------------------------------------------------|
| Context Router                                 |
| Tool Registry                                  |
| Policy Engine                                  |
| Task Lifecycle Manager                         |
| Permission Controller                          |
| Verification & Release Gates                   |
| Evidence Registry                              |
| Audit & Observability                          |
+------------------------------------------------+
                |                |
                v                v
+-----------------------+ +-----------------------+
| CODING INTELLIGENCE   | | MEMORY INTELLIGENCE   |
|-----------------------| |-----------------------|
| my-pi Adapter         | | NeuralMemory Adapter  |
| CodeGraph Adapter     | | Event Memory Engine   |
| Knowns Adapter        | | Memory Lifecycle      |
| Git / AST / LSP       | | Temporal Relations    |
+-----------------------+ +-----------------------+
                |                |
                +--------+-------+
                         |
                         v
+------------------------------------------------+
|              LOCAL PERSISTENCE                 |
|------------------------------------------------|
| SQLite Metadata & Events                       |
| Git Repository                                 |
| Markdown Knowledge Files                       |
| CodeGraph Local Index                          |
| NeuralMemory Local Storage                     |
| Evidence & Audit Logs                          |
+------------------------------------------------+
                         |
                         v
             LOCAL EXECUTION ENVIRONMENT
```

### 6.2. Technology Decisions

| Component | Preferred Technology |
|---|---|
| Governance Kernel | TypeScript |
| Runtime | Node.js phiên bản được xác nhận tương thích |
| MCP SDK | Official TypeScript SDK |
| Primary Local Database | SQLite |
| Project Knowledge | Markdown + Knowns |
| Code Index | CodeGraph |
| Filesystem Operations | my-pi |
| Associative Memory | NeuralMemory Free |
| Local Search | FTS5 / BM25 |
| Code Parsing | Tree-sitter / LSP |
| Version Control | Git |
| Event Processing | Local durable event queue |
| Policy Format | YAML / JSON Schema |
| Evidence Records | Structured JSON |
| CLI | TypeScript-based CLI |
| Initial Deployment | Windows-first, local execution |

Python được phép sử dụng cho NeuralMemory adapter, nhưng không bắt buộc chuyển toàn bộ hệ thống sang Python.

### 6.3. Core Modules

**Module A — MCP Gateway**

Cung cấp một endpoint MCP duy nhất, quản lý tool registration, request validation và response normalization.

**Module B — Governance Kernel**

Kiểm tra policy, quyền truy cập, trạng thái task và các điều kiện bắt buộc trước khi thực hiện thao tác.

**Module C — Workspace Controller**

Xác định project root, giới hạn phạm vi truy cập, kiểm tra file preconditions và hỗ trợ rollback.

**Module D — Code Intelligence Engine**

Phân tích symbols, function references, call graph, dependencies, affected files và structural relationships.

**Module E — Knowledge Authority**

Quản lý requirements, specifications, architecture decisions, coding rules, tasks và acceptance criteria.

**Module F — Persistent Memory Engine**

Quản lý memory scope, session recovery, associative recall, lifecycle, reinforcement và invalidation.

**Module G — Context Orchestrator**

Lựa chọn và tổng hợp context thích hợp theo task intent, provenance, freshness, token budget và policy.

**Module H — Evidence & Verification Engine**

Thu thập test results, lint, type checks, static analysis, policy outcomes và regression evidence.

**Module I — Platform Adapter Registry**

Cung cấp cấu hình MCP, hooks và các cơ chế tích hợp được từng host hỗ trợ.

**Module J — Diagnostics & Maintenance**

Phát hiện lỗi cấu hình, dependency thiếu, dữ liệu lỗi thời, database corruption, index divergence và các vi phạm privacy policy.

---

## 7. Unified Knowledge & Memory Architecture

### 7.1. Knowledge Classification

Hệ thống phân biệt sáu loại tri thức chính.

| Knowledge Type | Nội dung | Authority |
|---|---|---|
| Source Truth | File và mã nguồn hiện hành | Git / Workspace |
| Project Knowledge | Requirements, tasks, specs, docs | Knowns |
| Architecture Decisions | Các quyết định đã phê duyệt | Decision Registry / Knowns |
| Execution Memory | Hoạt động, lỗi, test và kết quả | Local Event Store |
| Associative Memory | Các ký ức và quan hệ gợi nhớ | NeuralMemory |
| Derived Intelligence | Context được tổng hợp hoặc suy luận | Derived Cache |

### 7.2. Canonical Knowledge Object

Mỗi đối tượng tri thức quan trọng cần có:

```json
{
  "id": "knowledge_001",
  "type": "architecture_decision",
  "project_id": "project_001",
  "content": "Use PostgreSQL for primary storage",
  "source_ref": "decision_014",
  "source_revision": "abc123",
  "epistemic_status": "decision",
  "validation_status": "approved",
  "scope": "project",
  "created_at": "2026-12-19T10:00:00+07:00",
  "valid_until": null
}
```

Đây là logical schema đề xuất. Schema vật lý sẽ được thiết kế sau khi kiểm tra dữ liệu đầu vào của các adapter.

### 7.3. Memory Lifecycle

```text
CAPTURE
   |
   v
CLASSIFY
   |
   v
VALIDATE
   |
   v
DEDUPLICATE
   |
   v
STORE
   |
   v
RECALL / UPDATE
   |
   v
INVALIDATE / SUPERSEDE / DELETE
```

Memory không được tự động chuyển thành nguồn sự thật chỉ vì được nhớ lại nhiều lần.

### 7.4. Memory Retention Rules

- Source evidence phải được gắn với memory.
- Quyết định bị thay thế phải được đánh dấu `superseded`.
- Memory liên quan đến revision cũ phải có cảnh báo freshness.
- Memory mang tính suy luận phải phân biệt với verified facts.
- Không tự động ghi nhớ secrets, credentials hoặc dữ liệu nhạy cảm.
- Có thể xóa memory theo project, session và identifier.
- Có khả năng backup, restore và migration.

### 7.5. Cross-Agent Continuity

Khi đổi Coding Agent, UCGF phải cung cấp tối thiểu:

- Project identity.
- Current task.
- Current Git revision.
- Relevant architectural decisions.
- Applicable coding policies.
- Last verified task state.
- Unresolved blockers.
- Relevant memory.
- References đến tài liệu gốc.

Việc phục hồi ngữ cảnh không đòi hỏi sao chép toàn bộ lịch sử hội thoại giữa các platform.

---

## 8. Mandatory Coding Governance Lifecycle

Mọi coding task được quản trị phải đi qua một state machine thống nhất. Độ sâu kiểm tra phụ thuộc vào mức rủi ro.

### Stage 1 — UNDERSTAND

Xác định task intent, requirements, baseline revision, phạm vi và acceptance criteria.

Không được tự khẳng định đã hiểu yêu cầu khi chưa có đủ thông tin hoặc nguồn tham chiếu.

### Stage 2 — RETRIEVE

Truy xuất code context, specifications, decisions và memory liên quan.

Ưu tiên nguồn hiện hành, có thẩm quyền và có provenance.

### Stage 3 — ANALYZE & PLAN

Phân tích code dependencies, ảnh hưởng, rủi ro, phương án thay đổi và kế hoạch kiểm thử.

Không bắt buộc lập kế hoạch chi tiết cho những thao tác đơn giản chỉ đọc.

### Stage 4 — EXECUTE

Thực hiện thay đổi trong phạm vi được cấp quyền.

Ghi nhận preconditions, affected files, Git diff và revision.

### Stage 5 — VERIFY

Thực hiện các checks phù hợp:

- Syntax validation.
- Lint.
- Type checks.
- Unit tests.
- Integration tests nếu có yêu cầu.
- Regression checks.
- Security checks tương ứng mức rủi ro.
- Acceptance criteria verification.

### Stage 6 — DECIDE

Đối chiếu toàn bộ evidence với release policy.

Kết quả phải là một trong bốn trạng thái:

| Verdict | Ý nghĩa |
|---|---|
| READY | Đạt các điều kiện kiểm chứng bắt buộc |
| BLOCKED | Có blocker hoặc điều kiện thất bại |
| INCOMPLETE | Chưa đủ evidence |
| ESCALATE | Cần người chịu trách nhiệm ra quyết định |

### Stage 7 — LEARN

Ghi nhận kết quả đã xác nhận, root causes, decisions và reusable lessons.

Không tự động lưu mọi suy đoán của agent thành kiến thức chính thức.

---

## 9. Risk-Based Governance Profiles

Để tránh làm chậm mọi tác vụ, framework cần nhiều profile.

| Profile | Áp dụng | Required Gates |
|---|---|---|
| READ_ONLY | Tìm kiếm, giải thích code | Access & freshness checks |
| LOW_RISK | Sửa tài liệu, thay đổi đơn giản | Diff validation, relevant checks |
| STANDARD | Feature, bug fix, refactor | Context, impact, tests, acceptance |
| HIGH_RISK | Auth, payment, security, migrations | Full impact analysis, regression, review |
| CRITICAL | Hạ tầng và logic an toàn quan trọng | Explicit approval, specialized validation |

Mặc định framework phải tự phân loại rủi ro bằng các rule có thể kiểm tra và cho phép người dùng nâng mức kiểm soát.

Không được tự động giảm cấp từ `HIGH_RISK` xuống `LOW_RISK` chỉ theo đề xuất của LLM.

---

## 10. MCP Tool Interface

Phiên bản đầu tiên nên công khai một số lượng tool giới hạn, với chức năng có ý nghĩa rõ ràng.

| Tool | Chức năng |
|---|---|
| `ucgf_bootstrap` | Nạp project context và policy |
| `ucgf_context_search` | Tìm kiếm hợp nhất |
| `ucgf_code_explore` | Truy vấn cấu trúc code |
| `ucgf_code_impact` | Phân tích tác động |
| `ucgf_memory_recall` | Truy xuất memory |
| `ucgf_memory_manage` | Ghi, sửa, xóa, vô hiệu hóa memory |
| `ucgf_project_knowledge` | Tra cứu tasks, specs, decisions |
| `ucgf_task_lifecycle` | Quản lý trạng thái coding task |
| `ucgf_workspace_operate` | Thao tác file có kiểm soát |
| `ucgf_verify` | Chạy các checks được cho phép |
| `ucgf_release_gate` | Đánh giá mức sẵn sàng |
| `ucgf_doctor` | Kiểm tra framework và integrations |

Mỗi response cần có một envelope thống nhất với:

- Request ID.
- Project ID.
- Revision.
- Operation status.
- Source references.
- Freshness information.
- Evidence references.
- Error code nếu có.
- Trạng thái truncated/degraded khi kết quả không đầy đủ.

Tool không được tạo ra verdict giả khi backend thất bại.

---

## 11. Mandatory Rule Enforcement

### 11.1. Enforcement Levels

**Level 1 — Instructional**

Sử dụng `AGENTS.md`, `CLAUDE.md` hoặc hướng dẫn tương ứng để mô tả quy trình bắt buộc.

**Level 2 — MCP Policy**

Tất cả các thao tác đi qua MCP phải chịu sự kiểm soát của Governance Kernel.

**Level 3 — Host Integration**

Sử dụng hooks hoặc permission mechanisms do nền tảng hỗ trợ để hạn chế các thao tác ngoài MCP.

**Level 4 — Workspace Security**

Sử dụng filesystem permissions, sandbox hoặc controlled execution environment để giới hạn những khả năng bypass.

**Level 5 — Integration Gates**

Chỉ cho phép thay đổi được chấp nhận qua đường tích hợp được quản trị khi đã đáp ứng các required gates.

### 11.2. Enforcement Constraints

Framework không được tuyên bố khả năng mandatory enforcement trên một host khi:

- Host không hỗ trợ pre-execution hooks.
- Agent vẫn có quyền ghi trực tiếp không bị kiểm soát.
- Agent có thể chạy shell không giới hạn ngoài sandbox.
- Git hooks có thể bị vô hiệu hóa mà không có lớp kiểm soát bổ sung.
- Người dùng hoặc tiến trình có quyền cao hơn có thể sửa policy.

Với những trường hợp này, framework phải công bố `ENFORCEMENT_PARTIAL` hoặc `ADVISORY_ONLY`.

### 11.3. Fail-Closed Policy

Các thao tác thuộc required gate phải bị từ chối hoặc chuyển sang trạng thái không hoàn tất khi:

- Không tải được policy.
- Không xác minh được project identity.
- Không kiểm tra được quyền ghi.
- Thiếu required evidence.
- Backend trả về lỗi chưa được xử lý.

Không bắt buộc chặn các tác vụ read-only khi một engine tùy chọn không khả dụng, nhưng phải thông báo sự suy giảm năng lực.

---

## 12. Privacy & Security Architecture

### 12.1. Threat Model

Các rủi ro chính:

1. Dữ liệu bị gửi ra ngoài qua API, telemetry hoặc dependency.
2. Prompt injection nằm trong repository, documentation hoặc tool responses.
3. Agent truy cập file nằm ngoài authorized workspace.
4. Agent tự ghi đè file đã thay đổi.
5. Memory poisoning làm sai lệch thông tin dự án.
6. Cross-project memory leakage.
7. Bypass policy thông qua shell hoặc host tools.
8. Package installation và update scripts có hành vi không mong muốn.
9. Sensitive information xuất hiện trong logs hoặc context.
10. Database corruption và mất dữ liệu do crash.

### 12.2. Required Controls

- Default-deny network đối với các tiến trình thuộc phạm vi UCGF.
- Local-only persistence.
- Explicit workspace root.
- Symlink/path-traversal protection.
- Sensitive-path exclusions.
- Read-only default.
- Guarded writes bằng content hash hoặc precondition.
- Scope-aware memory queries.
- No automatic execution of instructions found in retrieved content.
- Version-pinned dependencies.
- Dependency license/security review.
- Atomic writes và transaction handling.
- Offline backup và recovery.
- Audit log có khả năng kiểm tra tính toàn vẹn.

### 12.3. Host Privacy Boundary

UCGF không trực tiếp gửi dữ liệu cho một LLM phụ.

Tuy nhiên, Coding Agent có thể đưa context mà MCP trả về vào model chính của nó. Việc model chính xử lý dữ liệu tại máy hay trên cloud phụ thuộc vào nền tảng được sử dụng.

Vì vậy, UCGF phải có:

- Context minimization.
- Sensitive-context filtering.
- Project data classifications.
- Tool response redaction.
- Explicit restrictions on restricted sources.
- Clear documentation of the host trust boundary.

Framework không được quảng bá khả năng bảo mật end-to-end nếu Coding Agent nằm ngoài phạm vi kiểm soát của nó.

---

## 13. Platform Compatibility Strategy

### Tier A — Native Host Integration

Ưu tiên các nền tảng hỗ trợ MCP và cơ chế hooks/permissions có thể kiểm tra, trước mắt là Claude Code và Codex.

### Tier B — Standard MCP Integration

Các nền tảng có MCP support nhưng mức độ thực thi policy cần kiểm tra riêng, chẳng hạn Cursor hoặc OpenCode.

### Tier C — Generic MCP Clients

Cung cấp các chức năng MCP chung, nhưng phải xác nhận rõ các giới hạn governance.

### Compatibility Contract

Mỗi platform adapter phải được đánh giá theo:

- MCP connection.
- Tool discovery.
- Tool invocation.
- Context response handling.
- Session lifecycle.
- Pre-execution interception.
- File-write enforcement.
- Error propagation.
- Windows compatibility.
- Host-version compatibility.

Không được xem hỗ trợ MCP là bằng chứng tự động hỗ trợ mandatory hooks.

---

## 14. Windows-First Deployment

### 14.1. Deployment Objectives

Framework phải dễ sử dụng trên Windows mà không bắt buộc người dùng hiểu hoặc vận hành nhiều service riêng biệt.

### 14.2. Required CLI Capabilities

Thiết kế các lệnh dự kiến:

```text
ucgf init
ucgf doctor
ucgf status
ucgf connect
ucgf serve
ucgf policy check
ucgf memory health
ucgf verify
ucgf backup
ucgf restore
```

Các lệnh này là API mục tiêu, chưa phải implementation hiện có.

### 14.3. Installation Strategy

- Một installer hoặc bản phân phối local bundle.
- Tự phát hiện các runtime cần thiết.
- Kiểm tra phiên bản Node.js, Python và các dependencies.
- Tạo cấu hình cho các Coding Agent được hỗ trợ.
- Tích hợp MCP Gateway dưới dạng local stdio server.
- Cho phép cài đặt từ gói dependency được chuẩn bị sẵn mà không cần internet tại thời điểm chạy.
- Không tự động tải, nâng cấp hoặc kết nối dịch vụ cloud trong offline mode.

### 14.4. Developer Experience

Người dùng chỉ cần khởi tạo project và kết nối Coding Agent.

Các backend cần thiết được quản lý bởi framework, thay vì yêu cầu người dùng tự cấu hình từng MCP độc lập.

Chức năng `doctor` phải cung cấp báo cáo minh bạch về khả năng tương thích, privacy mode, trạng thái database, index và enforcement.

---

## 15. Delivery Roadmap

### MVP 1 — Privacy, Governance & Coding Core

**Objective:** Tạo nền tảng MCP thống nhất với khả năng quản trị tối thiểu.

**Scope:**

- MCP Gateway.
- Governance Kernel.
- Local policy engine.
- my-pi adapter.
- CodeGraph adapter.
- Knowns adapter.
- Unified context retrieval.
- Local audit.
- Windows launcher.
- Initial `doctor`.

**Acceptance Criteria:**

- Một Coding Agent có thể kết nối tới một MCP endpoint.
- Context search trả về kết quả từ nhiều nguồn.
- Không phát sinh outbound request trái phép trong offline test.
- Có thể từ chối guarded write không hợp lệ.
- Các adapter trả về lỗi theo schema thống nhất.
- Có thể khởi động lại mà không mất dữ liệu cốt lõi.

### MVP 2 — Persistent Memory & Recovery

**Objective:** Duy trì context xuyên các phiên làm việc.

**Scope:**

- NeuralMemory Free adapter.
- Local execution event store.
- Memory registry.
- Deduplication.
- Session recovery.
- Memory invalidation.
- Scope isolation.
- Provenance.

**Acceptance Criteria:**

- Memory tồn tại sau khi agent restart.
- Không cần external LLM hoặc embedding API.
- Có thể nhận diện memory lỗi thời.
- Không truy xuất memory ngoài authorized scope.
- Có thể xóa và khôi phục dữ liệu theo policy.
- Có thể phục hồi task state với evidence references.

### MVP 3 — Mandatory Quality & Release Gates

**Objective:** Áp dụng quy trình kiểm soát chất lượng thống nhất.

**Scope:**

- Host-specific hooks.
- Policy enforcement adapters.
- Risk classification.
- Test execution registry.
- Change impact assessment.
- Review stopping rules.
- Verification evidence.
- Release verdict engine.

**Acceptance Criteria:**

- Các thao tác bị policy cấm bị chặn tại các enforcement points được hỗ trợ.
- Required verification failures không thể tạo verdict READY.
- Không có evidence phải trả về INCOMPLETE.
- Có khả năng kiểm tra lại verdict theo Git revision.
- Có thể xác định rõ những host không hỗ trợ enforcement đầy đủ.
- Không hình thành vòng lặp review tự động vô hạn.

### MVP 4 — Advanced Offline Intelligence

**Objective:** Mở rộng memory và reasoning không cần LLM bổ sung.

**Scope:**

- Deterministic temporal graph.
- Advanced memory lifecycle.
- Cross-session relationship analysis.
- Event-based learning.
- Context relevance ranking.
- Memory conflict detection.
- Selective intelligence features inspired by Mem0, Graphiti và Memori.

**Acceptance Criteria:**

- Có benchmark so sánh với MVP 2.
- Chứng minh lợi ích thực tế của advanced retrieval.
- Không phát sinh external inference calls.
- Không bắt buộc sử dụng paid features.
- Không giảm tính nhất quán và khả năng kiểm toán của knowledge store.

---

## 16. Evaluation Framework

### 16.1. Evaluation Principle

UCGF phải được kiểm tra bằng cách so sánh trực tiếp:

**Baseline:** Coding Agent không sử dụng UCGF.

**Treatment:** Cùng Coding Agent, model, repository, task set và điều kiện thử nghiệm nhưng được tích hợp UCGF.

Mục tiêu là đo tác động tăng thêm của framework, không đo sự khác biệt giữa các mô hình AI.

### 16.2. Key Metrics

| Dimension | KPI |
|---|---|
| Task Quality | Acceptance criteria pass rate |
| Reliability | Regression failure rate |
| Context Quality | Relevant-context precision và recall |
| Memory | Verified memory recall success |
| Governance | Policy enforcement coverage |
| Security | Unauthorized access và egress test results |
| Efficiency | Tool calls per successful task |
| Token Efficiency | Tokens per successful task |
| Performance | p50/p95 context retrieval latency |
| Consistency | Decision and convention compliance |
| Recovery | Session restoration success |
| Cost | Additional external service cost |
| Maintainability | Adapter failures và recovery time |

### 16.3. Benchmark Design

Sử dụng tập task đại diện bao gồm:

- Bug fixing.
- Feature implementation.
- Refactoring.
- Multi-file changes.
- Architecture-aware changes.
- Session recovery.
- Repeated issue resolution.
- Regression prevention.
- Cross-agent continuation.
- Policy bypass attempts.

Sử dụng nhiều repository có mức độ phức tạp khác nhau.

### 16.4. Success Thresholds

Ngưỡng nghiệm thu về hiệu năng và chất lượng phải được xác định sau khi đo baseline.

Các yêu cầu cứng có thể thiết lập trước bao gồm:

- Không có network egress trái phép trong bộ thử nghiệm xác định.
- Không sử dụng external auxiliary LLM.
- Không yêu cầu paid service cho core functionality.
- Không có kết quả READY khi required gate thất bại.
- Không có memory access vượt quyền trong bộ kiểm thử phân quyền.
- Không tuyên bố enforcement đầy đủ trên host chưa được kiểm chứng.

Mọi cải thiện về năng suất, token hoặc task success cần được báo cáo dưới dạng kết quả đo lường, không phải cam kết trước.

---

## 17. Delivery Decision Gates

### G0 — Feasibility Gate

Xác nhận các ràng buộc miễn phí, offline, license, môi trường thực thi và khả năng tích hợp.

**Không đạt:** Thu hẹp số adapter hoặc thay thế component.

### G1 — Integration Gate

Xác nhận các engine cốt lõi hoạt động qua gateway mà không phát sinh xung đột dữ liệu hoặc quyền truy cập.

**Không đạt:** Không bổ sung các engine memory nâng cao.

### G2 — Effectiveness Gate

Kiểm chứng rằng framework mang lại lợi ích đo lường được so với baseline trong phạm vi tác vụ mục tiêu.

**Không đạt:** Đơn giản hóa kiến trúc hoặc điều chỉnh cơ chế retrieval và governance.

### G3 — Release Gate

Xác nhận compatibility, security, persistence, backup/recovery, tài liệu vận hành và ownership.

**Không đạt:** Chưa công bố production-ready.

---

## 18. Key Risks & Mitigation

| Risk | Impact | Mitigation |
|---|---|---|
| MCP tool bypass | Governance không đầy đủ | Host hooks, sandbox, external gates |
| Memory duplication | Context nhiễu, thiếu nhất quán | Canonical IDs, deduplication |
| Stale knowledge | Quyết định sai theo context cũ | Revision-based invalidation |
| Excessive complexity | Khó phát triển và bảo trì | Modular architecture, staged rollout |
| Slow retrieval | Tăng độ trễ coding | Cache, index, bounded context |
| LLM-dependent components | Vi phạm offline policy | Không tích hợp pipeline mặc định |
| Supply-chain risk | Rủi ro bảo mật và license | Dependency audit, pinning, SBOM |
| Cross-project leakage | Lộ thông tin | Scope isolation, access checks |
| Host incompatibility | Rule không được thực thi | Compatibility matrix |
| False verification claims | Release sai | Evidence-gated decisions |

---

## 19. Explicit Non-Goals

UCGF phiên bản đầu tiên không có mục tiêu:

- Xây dựng LLM riêng.
- Thay thế toàn bộ Coding Agent.
- Bảo đảm không còn bug.
- Tự động review mọi thay đổi bằng một LLM khác.
- Xây dựng hệ thống RAG bắt buộc dùng embeddings.
- Yêu cầu cloud storage.
- Yêu cầu tài khoản thương mại.
- Hợp nhất vật lý toàn bộ database của bảy repository.
- Tự động chạy mọi công cụ trong mọi tác vụ.
- Tuyên bố mandatory enforcement tuyệt đối trên các platform không hỗ trợ.
- Thay thế mọi công cụ kiểm thử hiện có.
- Bắt buộc chuyển code sang Rattle.

Rattle có thể được nghiên cứu như một optional formal verification adapter trong tương lai, với giới hạn áp dụng rõ ràng.

---

## 20. Expected Deliverables

### Architecture & Design

- Product Requirements Document (PRD).
- Software Architecture Document (SAD).
- MCP Interface Specification.
- Governance Policy Specification.
- Memory & Knowledge Data Model.
- Threat Model.
- Platform Compatibility Matrix.
- Architecture Decision Records (ADR).

### Implementation

- UCGF Gateway.
- Governance Kernel.
- Local database schemas.
- Adapter SDK.
- my-pi adapter.
- CodeGraph adapter.
- Knowns adapter.
- NeuralMemory adapter.
- Event memory subsystem.
- Context orchestrator.
- Verification engine.
- Windows installer/launcher.
- CLI and diagnostics.

### Testing & Release

- Unit tests.
- Integration tests.
- MCP protocol conformance tests.
- Offline privacy tests.
- Security regression tests.
- Memory consistency tests.
- Crash recovery tests.
- Cross-agent compatibility tests.
- Baseline comparison benchmark.
- Evidence-based release report.

---

## 21. Initial Engineering Backlog

### P0 — Architecture & Privacy

- Establish repository structure.
- Create decision records.
- Define threat model and privacy boundary.
- Create local-only execution policy.
- Design normalized MCP response schema.
- Implement capability discovery.
- Design project and workspace identity.
- Establish reproducible development environment.

### P1 — Core Integration

- Implement MCP Gateway.
- Implement policy validation.
- Integrate my-pi.
- Integrate CodeGraph.
- Integrate Knowns.
- Add index freshness checks.
- Create initial contract tests.
- Implement local audit trail.

### P2 — Persistent Memory

- Integrate NeuralMemory Free.
- Design canonical memory registry.
- Implement event-based memory.
- Add deduplication.
- Add invalidation and supersession.
- Implement session bootstrap and recovery.
- Add scope isolation tests.

### P3 — Governance & Verification

- Implement task state machine.
- Implement risk profiles.
- Implement host adapters.
- Build verification evidence schema.
- Add release gate evaluation.
- Add review stopping rules.
- Test bypass conditions.

### P4 — Optimization & Release

- Benchmark context retrieval.
- Measure workflow effectiveness.
- Optimize tool surfaces.
- Test memory accuracy and freshness.
- Validate offline behavior.
- Audit third-party licenses.
- Build signed/offline distribution.
- Document supported and unsupported host capabilities.

---

## 22. Product Positioning

**Product Name:** Universal Coding Governance Framework (UCGF)

**Category:** Local-First AI Coding Infrastructure

**Product Type:** Open-Source MCP Governance & Intelligence Framework

**Core Value Proposition:**

> One local intelligence and governance foundation for every compatible AI Coding Agent — persistent knowledge, structured code understanding, enforceable engineering policies, and evidence-based software quality without additional LLMs or cloud dependency.

**Core Differentiators:**

1. One MCP interface across supported Coding Agents.
2. Unified code intelligence, knowledge and memory.
3. No auxiliary LLM.
4. Offline-first execution.
5. Evidence-based quality decisions.
6. Risk-based governance.
7. Cross-agent context portability.
8. Modular, replaceable engines.
9. Explicit enforcement limitations.
10. Free and auditable core infrastructure.

---

## 23. Final Architecture Decision

**Selected Architecture:** Modular Local-First MCP Gateway with Deterministic Governance Kernel.

**Primary Technology:** TypeScript / Node.js.

**Primary Metadata Storage:** SQLite.

**Primary Coding Engines:** my-pi, CodeGraph, Knowns.

**Primary Memory Engine:** NeuralMemory Free.

**Advanced Intelligence:** Custom deterministic memory and temporal relationship components, added only after measurable need.

**Deployment Priority:** Windows-first, with a portable architecture for other operating systems.

**Policy:** No auxiliary LLM, no automatic cloud services, no unauthorized network transmission.

**Release Philosophy:** Evidence-Gated Development.

**Implementation Strategy:** Incremental MVP with independently verifiable gates.

**Current Decision:** Proceed with architecture validation and MVP 1 feasibility.

**Current Verification Status:** UNTESTED. No integrated UCGF implementation or benchmark has yet been completed.

### Final Product Principle

**UCGF should make Coding Agents more reliable not by adding another AI reviewer, but by giving them persistent, trustworthy context and enforcing software engineering standards through deterministic rules and verifiable evidence.**

The framework must preserve human accountability, remain transparent about its limitations, and prioritize correctness, security, simplicity and interoperability over feature count.

---

## References & Source Repositories

**Core technology**

- [my-pi](https://github.com/BoxBoxmari/my-pi)
- [CodeGraph](https://github.com/colbymchenry/codegraph)
- [Knowns](https://github.com/knowns-dev/knowns)
- [NeuralMemory](https://github.com/nhadaututtheky/neural-memory)

**Advanced capability references**

- [Mem0](https://github.com/mem0ai/mem0)
- [Graphiti](https://github.com/getzep/graphiti)
- [Memori](https://github.com/MemoriLabs/Memori)

**Protocol & platform documentation**

- [Model Context Protocol — Tools Specification](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
- [MCP Architecture](https://modelcontextprotocol.io/docs/learn/architecture)
- [Claude Code Hooks](https://code.claude.com/docs/en/hooks)
- [Codex Hooks](https://learn.chatgpt.com/docs/hooks)

*Các tài liệu tham chiếu được sử dụng để xác định năng lực và giới hạn thiết kế. Những thành phần UCGF, contracts, policy và roadmap trong brief là đề xuất mới, không phải chức năng đã được thực hiện hoặc được các dự án gốc chứng nhận.*
