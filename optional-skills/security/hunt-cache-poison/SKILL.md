---
name: hunt-cache-poison
description: "Use when hunting cache poisoning and cache deception."
version: 1.0.0
author: Raphael
license: MIT
platforms: [linux, macos, windows]
metadata:
  raphael:
    tags: [bug-bounty, hunt-cache-poison]
    category: security
---
-

## Crown Jewel Targets

Cache poisoning is high-value because a single poisoned cache entry can affect thousands or millions of victims simultaneously — one request, mass exploitation. Payout scales with blast radius.

**Highest-value targets:**
- **CDN-served assets** (cdn.shopify.com, cloudfront distributions, Fastly/Akamai edges) — poisoning these affects every visitor globally
- **E-commerce...

This skill exceeds 14000 characters and is split into reference parts. Each part is a standalone section of the original procedure.

## Parts
  - references/part-01.md
  - references/part-02.md
