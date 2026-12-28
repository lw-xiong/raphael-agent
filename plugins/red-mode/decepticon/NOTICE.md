# Decepticon operator docs — provenance

Copied verbatim from [BitterSecurity/Decepticon](https://github.com/BitterSecurity/Decepticon)
(Apache-2.0), upstream commit `07b2fa689be8b2578caf5533ab03fbccb828bf46`:

- `SKILL.md`, `reference.md`, `examples.md` — from `skills/decepticon/` (operator guide for the
  installed `decepticon` CLI, MCP tool reference, workflow examples).
- `external-agents.md` — from `docs/integrations/` (registering `decepticon mcp serve` with
  external coding agents).

These docs describe the upstream Docker stack (Kali sandbox, tmux sessions, LangGraph, Neo4j).
RED MODE uses them as the integration path for running the real stack alongside Ciel and binding
its MCP tools; the tracking layer in this plugin (scope gate, findings, traffic, dual-graph) stays
Ciel-native. No files modified; upstream license and notices apply.
