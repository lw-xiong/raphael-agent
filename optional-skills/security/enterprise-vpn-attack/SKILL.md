---
name: enterprise-vpn-attack
description: "Use when hunting enterprise VPN attack surface on a target."
version: 1.0.0
author: Raphael
license: MIT
platforms: [linux, macos, windows]
metadata:
  raphael:
    tags: [bug-bounty, enterprise-vpn-attack]
    category: security
---
-

## When to use this skill

Trigger when recon surfaces:
- `*.<client>.example/+CSCOE+/logon.html` or similar `+CSCOE+` paths → Cisco ASA / AnyConnect
- `intranet.*` / `vpn.*` / `connect.*` / `webvpn.*` / `wc.*` / `remote.*` subdomains
- Port 443 returning login pages with `Server: Apache` or banner like "AnyConnect", "FortiGate", "NetScaler", "GlobalProtect", "Pulse", "Ivanti"
- TCP 8443 / 4443 /...

This skill exceeds 14000 characters and is split into reference parts. Each part is a standalone section of the original procedure.

## Parts
  - references/part-01.md
  - references/part-02.md
