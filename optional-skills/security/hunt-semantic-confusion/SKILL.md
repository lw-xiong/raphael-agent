---
name: hunt-semantic-confusion
description: Test parser differentials and semantic confusion bugs.
version: 1.0.0
author: Raphael
license: Apache-2.0
platforms: [linux, macos, windows]
metadata:
  raphael:
    tags: [pentest, parsing, normalization, differential]
    category: security
---

# Hunt Semantic Confusion Skill

Semantic confusion exists when a security decision and a privileged consumer disagree about the meaning of the same attacker-influenced data. Use it when two or more components consume one value: safe in one representation, dangerous after a later decode, normalization, fallback, or field mutation. The reusable unit is the boundary and its invariant — not a CVE-specific string.

## When to Use

- A validator, router, proxy, framework, parser, filesystem, cache, or browser all touch the same value
- Path/URL/origin checks implemented as string prefixes; decode or normalization steps after the check
- Email-based identity: recovery, magic links, invitations, OAuth account linking
- Upload detection vs content consumption; edge policy vs internal dispatch
- npm/npx or similar namespace fallback that can resolve attacker-named packages

Do not use it for pure ownership drift where every component resolves the name consistently — a representation, alias, identity, or resolution mismatch must be present.

## Prerequisites

- Authorization for active differentials on the target; destination allowlist and request/rate/body/timeout ceilings
- Raw-byte-capable HTTP client (`curl`, `nc`, or a raw-socket script via `terminal`) — high-level clients normalize ambiguities away
- A controlled canary: synthetic protected resource, reversible marker, constant per-test callback identifier
- Crash/exhaustion cases only in a restartable isolated lab with health monitoring

## How to Run

1. **Define the invariant** — what all components must agree on: origin, path, type, handler, identity, length, or package name.
2. **Draw the transformation graph** — raw bytes → transport parser → proxy representation → authz decision → rewrite/decode/normalization → internal dispatch → final sink. Record each edge: exact representation, owning component, transformation, decision made before/after it, whether both values coexist, and semantic type changes (filename→URL, MIME→handler).
3. **Capture a clean baseline** with raw request and response bytes.
4. **Build a focused differential matrix** — vary one axis at a time; only axes supported by the stack:

   | Axis | Representative variants |
   |---|---|
   | Encoding | raw, once, twice, mixed case, malformed Unicode |
   | Structure | duplicate, comma-joined, empty member, quoted, comment-like suffix |
   | Path | `/`, `\`, `//`, dot segments, absolute, sibling-prefix collision |
   | URL | userinfo, numeric IP, alternate radix, trailing dot, fragment/query split |
   | Transport | HTTP/1.1, HTTP/2, chunked/fixed body, delayed DATA, oversized body |
   | Lifecycle | normal, error, retry, internal redirect, cache hit, background worker |
   | Consumer | edge, application, library, filesystem, interpreter, browser |

5. **Diff everything** — status, headers, body digest/length, timing, redirects, cache state, out-of-band callbacks. Replay through different paths: direct origin vs CDN, HTTP/1.1 vs HTTP/2, sync vs background.
6. **Cluster responses by behavior** before escalating; small differentials reveal component boundaries.
7. **Isolate the disagreement** — paired inputs differing at exactly one boundary, both interpretations explained. Prove the primitive with the canary, then escalate by capability: Read → influence → write → dispatch → execute.

## Quick Reference

| Confusion class | Core probe |
|---|---|
| Parser differentials | Same bytes to browser/framework/proxy/backend; duplicates, first-vs-last match, invalid-token recovery |
| Normalization drift | Percent-decode count, Unicode forms, slash handling, dot-segment removal, IDNA, numeric IP, case folding |
| Email/IDNA identity drift | Fuzzy lookup + delivery to submitted address vs stored canonical address; recovery/magic-link/invite flows |
| Field/type overloading | Shared field reused as path vs URL, content type vs handler; implicit fallback when the intended field is empty |
| Lifecycle/state drift | Error paths that should stop processing; stale metadata copied into retries/subrequests/caches |
| Boundary translation | HTTP/2→HTTP/1 framing, proxy rewriting, upload detector vs consumer, client router → API request |
| Namespace fallback | Lookup order across path/`PATH`/cache/registries; missing-entry behavior; npm scoped-package → unscoped `bin` name |

Chaining: auth/ACL bypass → protected route or file; path/URL confusion → source disclosure, SSRF, local socket; detector/consumer mismatch → active upload processing or inline browser execution; namespace fallback → attacker-controlled code resolution.

## Procedure

1. **Black-box mapping.** Change one representation axis at a time from the baseline; diff the full response and callbacks; replay through alternate paths; cluster before escalating.
2. **Source-aware mapping** (when source is available). Find every read and write of shared request/context fields, not just the obvious sink. Trace route matching, auth middleware, rewrites, internal redirects, handler selection in execution order. Inventory decode/parse/normalize calls and note ignored return values. Search for compatibility fallbacks, legacy aliases, permissive recovery, search-path iteration.
3. **Repeatable harnesses.** For two local parsers or validator/consumer functions, express the expected relationship as a `hypothesis` property with bounded sizes; keep the minimized disagreement as a regression test. For ordered HTTP flows (cookies, redirects, captured values), encode vulnerable/fixed/negative-control environments with `hurl`. Use raw-byte harnesses when a high-level client would normalize the ambiguity away. Separate input generation from transport — generators become active fuzzers against a live target.
4. **Browser consumers.** When the final consumer is a browser context, worker, cache, or navigation state machine, drive the checks with `browser_exec`.
5. **Cross-check versions/configurations** — reproduce on a fixed version or hardened configuration when possible.

## Pitfalls

- Changing several axes at once — the disagreement stops being attributable to a boundary
- Trusting a high-level HTTP client — it normalizes away the exploit before sending
- Putting target-derived secrets in an OAST label or body — use a constant per-test callback identifier
- Reporting a WAF bypass where the application itself rejects the request identically
- Claiming a Unicode/Punycode lookalike is a finding when it neither selects another principal nor receives that principal's authority
- Naming a specific collation or normalizer without source/config/version evidence — report observed equivalence and routing behavior
- Assuming a WAF or authz sidecar sees the full body or the final normalized request

## Verification

A valid confusion finding includes: the exact bytes or structured input supplied; the representation seen by the security control; the different representation seen by the final consumer; the transformation or lifecycle event that created the difference; paired control and exploit results across repeat runs; version/protocol/configuration prerequisites; a minimal impact proof not depending on unrelated undefined behavior.

False positives: different error messages with identical final authorization and sink behavior; odd syntax accepted but downstream consumers preserve the safe meaning; normalization visible only in logs; permissive DB comparison where recovery still delivers to the stored canonical address; a search-path candidate that cannot be created, claimed, loaded, or executed.

Record findings in `./pentest-findings/findings.json`:

```json
{"id": "conf-001", "title": "Prefix allowlist bypassed via sibling-prefix path", "severity": "high", "target": "app.example.com", "endpoint": "/files/..%2fadmin%2f", "vuln_class": "semantic-confusion-normalization", "evidence": "authz sees /files/..., handler resolves /admin/...; both interpretations captured", "reproduction": "curl --path-as-is 'https://app.example.com/files/..%2fadmin%2f'", "remediation": "segment-aware allowlist comparison after final normalization"}
```
