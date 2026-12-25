---
name: hunt-ntlm-info
description: "Use when a target advertises NTLM or Negotiate auth."
version: 1.0.0
author: Raphael
license: MIT
platforms: [linux, macos, windows]
metadata:
  raphael:
    tags: [bug-bounty, hunt-ntlm-info]
    category: security
---
-

## Crown Jewel Targets

NTLM info disclosure is a **Medium-severity finding when chained to context** — the leak itself is intentional protocol behavior (RFC-compliant NTLMSSP challenge), but on internet-exposed enterprise infrastructure it provides exact reconnaissance for the next stage of an attack. Highest-value targets:

- **Internet-reachable IIS / SharePoint / Exchange / OWA** with dual-au...

This skill exceeds 14000 characters and is split into reference parts. Each part is a standalone section of the original procedure.

## Parts
  - references/part-01.md
  - references/part-02.md
