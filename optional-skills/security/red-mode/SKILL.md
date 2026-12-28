---
name: red-mode
description: "Use when running RED MODE offensive engagements in raphael."
version: 1.0.0
author: Ciel
license: MIT
---

# RED MODE — Decepticon kill chain + ARTEX control plane in Raphael

## When to Use

Running an offensive-security engagement inside raphael: target scope gate, interception approval
rules, target noise governor, evidence-bound findings, asset coverage, traffic capture — plus the
Decepticon red-team specialist playbooks for kill-chain work.

## What the plugin provides

| Capability | Tools |
|---|---|
| Scope / target gate | `pre_tool_call` hook — blocks out-of-scope tool calls |
| Interception / approval rules | `pre_tool_call` hook — regex + argv-prefix rules |
| Target noise governor | per-host token bucket + 429/503 backoff |
| Evidence-bound findings ledger | `finding_record` / `finding_verify` / `finding_retest` / `finding_list` / `finding_report` |
| Asset graph + coverage | `asset_observe` / `asset_list` / `asset_import` / `asset_anchor` / `intent_add` / `fact_add` / `coverage_report` |
| Traffic store + replay + HAR | `traffic_record` / `traffic_list` / `traffic_replay` / `traffic_import_har` / `traffic_export_har` |
| Recording MITM proxy | `raphael red-mode proxy --port 8788` (HTTP + TLS capture, local CA) |
| Decepticon kill chain | verbatim playbooks in `plugins/red-mode/agents/` |
| Real Decepticon stack (optional) | operator docs in `plugins/red-mode/decepticon/` + `decepticon mcp serve` |

## Configuration

```yaml
plugins:
  enabled:
    - red-mode
  entries:
    red-mode:
      settings:
        scope:
          allow: ["example.com", "*.example.com"]
        noise:
          profile: balanced
```

State lives under `<raphael home>/red-mode/`; a pre-rename `<raphael home>/engagement-guard/`
directory migrates automatically on first load.

## Decepticon kill-chain playbooks

`plugins/red-mode/agents/standard/` ships 21 specialist prompts (orchestrator, planner, recon,
exploit, postexploit, analyst, AD/cloud/ICS/IoT/mobile/wireless/OSINT operators, phisher,
forensicator, reverser, contract auditor, supply chain, finding verifier + reporter, autohunt);
`agents/vulnresearch/` ships the scanner → detector → verifier → patcher → exploiter pipeline.
Verbatim from BitterSecurity/Decepticon (Apache-2.0) — see `agents/README.md` and
`decepticon/NOTICE.md`.

Usage: one objective per subagent, the playbook text as its operating brief; map sandbox bash →
`terminal`, knowledge graph → asset/finding tools. The scope gate and approval rules keep
enforcing RoE regardless of playbook; playbooks never grant target authorization.
