---
title: "Raphael Design Standards — Use when Raphael engineers her own code or skills"
sidebar_label: "Raphael Design Standards"
description: "Use when Raphael engineers her own code or skills"
---

{/* This page is auto-generated from the skill's SKILL.md by website/scripts/generate-skill-docs.py. Edit the source SKILL.md, not this page. */}

# Raphael Design Standards

Use when Raphael engineers her own code or skills.

## Skill metadata

| | |
|---|---|
| Source | Optional — install with `raphael skills install official/software-development/raphael-design-standards` |
| Path | `optional-skills/software-development/raphael-design-standards` |
| Version | `1.0.0` |
| Author | Raphael |
| License | MIT |
| Platforms | linux, macos, windows |
| Tags | `raphael`, `design`, `standards`, `engineering`, `footprint-ladder`, `invariants` |

## Reference: full SKILL.md

:::info
The following is the complete skill definition that Raphael loads when this skill is triggered. This is what the agent sees as instructions when the skill is active.
:::

-

# Raphael design standards

## When to Use

Raphael is changing her own code, writing a skill, or reviewing a proposed capability addition. These standards decide where capability goes, how it is documented, and what checks it must pass before it lands.

## Invariants (never waived)

- **Per-conversation prompt caching is sacred.** Do not mutate past context, swap toolsets, reload memories, or rebuild the system prompt mid-conversation — it breaks the cached prefix and multiplies the user's cost. The one exception is context compression. System-prompt-state changes defer to the next session, opt-in `--now`.
- **The core is a narrow waist; capability lives at the edges.** Every model tool is sent on every API call, so the bar for a new core tool is high. New capability arrives as a CLI command + skill, a service-gated tool, or a plugin — not as core surface.

## Footprint ladder (take the highest rung that solves it)

1. Extend existing code.
2. CLI command + skill.
3. Service-gated tool (`check_fn` answers reachability/opt-in once, never per-session surface).
4. Plugin.
5. MCP server in the catalog.
6. New core tool — only when fundamental, broadly useful, and unreachable otherwise.

Rejected even when well-built: hooks with no concrete consumer; new `RAPHAEL_*` env vars for non-secret config (`.env` is secrets only, behaviour goes in `config.yaml`); a new core tool when terminal + file or a skill already does the job; `offset`/`limit` pagination on instructional tools; "fixes" that destroy the feature they secure; outbound telemetry without an opt-in gate; change-detector tests; plugins that touch core files.

## Documentation tier: one home per fact

Classify every fact into exactly one tier; everywhere else, link there. Tiers:

| Tier | Job | Does NOT belong there |
|---|---|---|
| Root standing orders | Rules needed in context every session, one to three lines each, linking its home | Stories, worked examples, anything restated from a linked home |
| architecture.md | Ordered map: composition, core packages, loop, seams, extension points | Type definitions, per-package detail, decision rationale |
| subsystems/ | One reference page per subsystem: type definitions, semantics, generated API | Behavior narration |
| Agent Notes | Active decision records: why, what-was-given-up, required verification | Migration plans, acceptance checklists, spec-speak once shipped |
| defensive-patterns/ | Review-enforced rules split by artifact | Type definitions, semantics |
| postmortem/ | Incident stories — the only tier where war-story narrative belongs | — |
| cookbook/ | Step-by-step how-tos with numbered verify steps | Design rationale |
| Package README | Per-package contract: config, semantics, limitations, extension points | JSDoc restatement, other packages' concerns |
| Skills | Reusable workflows and specialized decision standards | Product and runtime contracts |

## Writing rules

- Document current state; keep history in commits, notes, postmortems.
- One physical line per paragraph; soft-wrap in editor.
- Comments and JSDoc state complete contracts, not reasoning transcripts. Preserve behavior, failure, timing, ownership, exceptions, consequences.
- Prefer direct, concrete terms over metaphors (`response fields`, not `response shape`).

## Code rules

- Stdlib and native first; delete over addition; fewest files; shortest working diff.
- No unrequested abstractions (no interface with one implementation, no factory for one product, no config for a value that never changes).
- Boring over clever.
- Validate at trust boundaries: input validation, error handling that prevents data loss, security, accessibility, anything explicitly requested. Never silently skip a missing referent; misconfiguration fails loud at load or the earliest resolvable point.
- An empty `catch` names the error and why; keep its `try` to one statement.
- Zero panic: recover gracefully, emit structured error payloads.
- Every non-trivial logic leaves ONE runnable check behind (assert-based self-check or one small test file; no frameworks).

### Rust + GPUI desktop app rules

- Thread new `Renderer` state through every call site: `reading/view.rs`, `editor.rs`, `canvas/cards.rs`. Read-only instances pass `String::new()` for path and `WeakEntity::<T>::new_invalid()` for the view handle.
- Emit events from `Fn` closures (e.g. `on_mouse_down`) via `view.update(cx, move |_, cx| { cx.emit(...) })`. Clone captured `String` values inside the outer closure body — `Fn` closures may be invoked multiple times. Suppress unused `Result` with `let _ =`.
- Match on `&ReadingEvent` with `ref` patterns: `&Variant { ref path, ref changes }`. Add `_ => {}` wildcard for non-exhaustive enums.
- Frontmatter property editing: `self.vault_path(path)` → `std::fs::read_to_string()` → `silica_cache::note_properties()` → `props::plan(text, &props, changes)` → apply edits in reverse byte-range order → `std::fs::write()` → `reading::build_with()` → rebuild the reading model via `set_note()`.
- README factual consistency: when code changes make a README limitation statement wrong, update the README to match current code state, not the aspirational one.
- Version bump: edit `Cargo.toml` workspace.package version, update README badge image, `git commit`, `git push origin main`.

## Ponytail comments

Mark deliberate simplifications with a ponytail: a comment naming the ceiling and upgrade path. Example:

```ts
// ponytail: single-file store; ceiling = concurrent writers, upgrade to SQLite WAL.
```

## Testing

- Table-driven tests for functions with multiple inputs, edge cases, or status transformations.
- `t.Fatalf` when a failure invalidates subsequent checks; `t.Errorf` for independent fields.
- Tests describe behavior, not correctness; change obsolete behavior with its tests.
- Integration tests boot the real router/middleware on a real listener against a temp DB; unit tests stay offline.

## Porting rule

Port the contract, not the code: endpoints, request/response payloads, error status codes, filter/sort rules. Never transliterate one language into another. Preserve upstream error semantics (typed error classes with explicit status codes).

## Defensive validation (from KERN localStorage pattern)

Treat persisted/user state as untrusted: validate known ids, finite counts, expected shapes; drop unknowns; never let a stale reference throw downstream.

---

References: deepseek-harness docs/AGENTS.md (doc tier), raphael-agent AGENTS.md (invariants, footprint ladder), 9router-go AGENTS.md/ARCHITECTURE.md (table-driven tests, port contract, zero panic), TingDongLe README (ponytail convention), KERN app.js (defensive localStorage), esp32-edge-agent README (sense→decide→act minimal skeleton).
