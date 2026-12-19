---
id: decision_002
title: Inherit deterministic functions only from mem0, graphiti, and Memori
entity_key: memory.architecture
status: active
valid_at: 2026-12-19T00:00:00.000Z
---

Do not bundle LLM-dependent or heavy external DB runtimes (Qdrant, Neo4j, Ollama). Implement deterministic lifecycle/history (mem0), bi-temporal + RRF (graphiti), and execution event trace (Memori) directly in 5 SQLite tables.
