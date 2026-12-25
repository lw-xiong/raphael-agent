---
name: review-swarm
description: "Parallel read-only multi-agent review of a git diff."
version: 1.0.0
author: Raphael (adapted from Dimillian/Skills via sickn33/agentic-awesome-skills)
license: MIT
platforms: [linux, macos, windows]
metadata:
  raphael:
    tags: [code-review, diff-review, multi-agent, parallel-review, security, reliability, contracts]
    category: software-development
    related_skills: []
---
-

# Review Swarm

Parallel read-only multi-agent review of a git diff or explicit file scope. Four sub-agents review in parallel; the main agent aggregates, filters, and prioritizes findings. Review-only — sub-agents do not edit files, and the main agent does not apply fixes.

## When to Use

- Parallel review of a current git diff or explicit file scope
- Finding behavioral regressions, security/privacy risks, performance/reliability issues, and contract/test coverage gaps
- When the user asks for a review swarm or parallel diff review

## Step 1: Determine Scope and Intent

Scope preference order:
1. Files or paths explicitly named by the user
2. Current git changes (`git diff`, `git diff --cached`)
3. An explicit branch, commit, or PR diff
4. Most recently modified tracked files (only if no clearer diff)

If no clear scope, stop and say so.

Build an intent packet:
1. What behavior is meant to change
2. What behavior should remain unchanged
3. Constraints (compatibility, rollout, security, migration)

## Step 2: Launch Four Read-Only Reviewers in Parallel

For each sub-agent: same scope, same intent packet, read-only, concise findings only (file/line, issue, why it matters, follow-up, confidence). No nits, style preferences, or speculative concerns without concrete impact.

Concurrency ceiling: the LLM provider saturates on large parallel fan-outs (HTTP 429/502). Launch reviewers in small waves rather than one large burst, and verify each report artifact actually landed on disk before treating a slice as complete. If the provider is saturated, fall back to running the reviews sequentially or doing the work manually instead of retrying the burst — retrying a saturated fan-out just burns slots.

### Reviewer 1: Intent and Regression
- Unintended behavior changes outside scope
- Broken edge cases or fallback paths
- Contract drift between callers and callees
- Missing updates to adjacent flows

### Reviewer 2: Security and Privacy
- Missing/weak authn or authz checks
- Unsafe input handling, injection risks, validation gaps
- Secret, token, or sensitive data exposure
- Risky defaults, permission expansion, trust of unverified data

### Reviewer 3: Performance and Reliability
- Duplicate work, redundant I/O, unnecessary recomputation
- Added work on startup/render/request hot paths
- Leaks, missing cleanup, retry storms, subscription drift
- Ordering, race, or failure-handling problems

### Reviewer 4: Contracts and Coverage
- API, schema, type, config, or feature-flag mismatches
- Migration or backward-compatibility fallout
- Missing or weak tests for changed behavior
- Missing logs, metrics, assertions, or error paths

## Step 3: Aggregate and Filter Findings

- Drop duplicates, weak/speculative claims, issues conflicting with stated intent
- Drop minor style comments unless they hide a real bug or maintenance risk
- Normalize: file/line, category (regression/security/reliability/contracts), severity (high/medium/low), why it matters, recommended fix, confidence

## Step 4: Order the Output

1. High-severity, high-confidence issues
2. Medium-severity issues worth fixing before merge
3. Lower-severity issues or follow-ups

If no material issues, say so directly.

## Step 5: Recommend a Path Forward

- `fix now`, `fix soon`, `optional follow-up`
- Do not implement fixes as part of this skill — read-only review plus prioritized recommendation only.

## Limitations

- Sub-agents are read-only; no `apply_patch`, staging, commit, or state mutation.
- Provider saturation: parallel fan-outs can trigger HTTP 429/502 rate limits. Keep the burst small, verify artifacts landed, and fall back to sequential or manual work when saturated rather than retrying the burst.
- For tiny diffs, local review is acceptable instead of launching four sub-agents.
