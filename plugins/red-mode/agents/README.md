# Decepticon agent playbooks

Verbatim system prompts from [BitterSecurity/Decepticon](https://github.com/BitterSecurity/Decepticon)
(Apache-2.0, copied at upstream commit `07b2fa6`). They are **data** for the red-mode skill: load one
as the operating brief for a subagent — one objective per subagent, fresh context, the Decepticon
model.

- `standard/` — 21 kill-chain specialists: `decepticon` (orchestrator), `soundwave` (planner),
  `recon`, `exploit`, `postexploit`, `analyst`, `ad_operator`, `cloud_hunter`,
  `contract_auditor`, `reverser`, `osint_operator`, `phisher`, `mobile_operator`,
  `wireless_operator`, `iot_operator`, `ics_operator`, `forensicator`,
  `supply_chain_operator`, `finding_verifier`, `finding_reporter`, `autohunt`.
- `vulnresearch/` — the five-stage vulnerability-research pipeline (`scanner`, `detector`,
  `verifier`, `patcher`, `exploiter`) plus the `vulnresearch` orchestrator.

## Use in Ciel

The prompts were written for Decepticon's toolset. Map: sandbox bash → `terminal`, browser →
`browser_exec`, knowledge graph → the red-mode asset/exploration tools, findings →
`finding_record`, OPPLAN → the exploration graph (goal → intent nodes). Spawn one objective per
subagent with the playbook text as its brief; report results back through `finding_record` /
`exploration_add_node` so the dual-graph ledger stays evidence-bound.

The scope gate, approval rules and noise governor apply to every call the subagent makes — RoE and
target scope stay enforced regardless of which playbook runs. The playbooks never grant target
authorization; only the configured scope does.
