---
title: "Book To Skill — Use when turning a book, PDF, EPUB or docx into a"
sidebar_label: "Book To Skill"
description: "Use when turning a book, PDF, EPUB or docx into a"
---

{/* This page is auto-generated from the skill's SKILL.md by website/scripts/generate-skill-docs.py. Edit the source SKILL.md, not this page. */}

# Book To Skill

Use when turning a book, PDF, EPUB or docx into a.

## Skill metadata

| | |
|---|---|
| Source | Optional — install with `raphael skills install official/note-taking/book-to-skill` |
| Path | `optional-skills/note-taking/book-to-skill` |
| Version | `1.0.0` |
| Author | Raphael Agent |
| License | MIT |
| Platforms | linux, macos, windows |
| Tags | `note-taking`, `book-to-skill` |

## Reference: full SKILL.md

:::info
The following is the complete skill definition that Raphael loads when this skill is triggered. This is what the agent sees as instructions when the skill is active.
:::

-

# Book-to-skill (local wrapper)

Vendor skill by virgiliojr94, MIT. Upstream instructions live at `references/upstream-SKILL.md` (879 lines) — read the cited `§Step N` section when you run a step. Never edit that file; it tracks upstream.

Local install: `~/.raphael/skills/note-taking/book-to-skill/`. Extractor venv: `.venv/bin/python` (pdfminer.six, pypdf, python-docx, ebooklib, bs4, striprtf, trafilatura).

## Run the extractor

```bash
cd ~/.raphael/skills/note-taking/book-to-skill
.venv/bin/python scripts/extract.py <path-or-glob>... [--mode technical|text]
```

Writes `full_text.txt` + `metadata.json` to `~/.raphael/cache/scratch/book_skill_work-<pid>/`. Quote the path from the run output; do not assume it.

**Scanned PDFs fail here** — the extractor refuses image-only PDFs (verified on `HSK1_Textbook.pdf`). Convert first, then feed the Markdown:

```bash
~/.local/bin/tingdongle "<scan>.pdf" --stdout --ocr > "$HOME/.raphael/cache/scratch/<slug>.md"
.venv/bin/python scripts/extract.py "$HOME/.raphael/cache/scratch/<slug>.md"
```

## Modes

1. **Full conversion** (default, paths given, no instruction) → steps 0–10, full skill out.
2. **Analyze only** ("just extract", "analyze") → steps 0–3, report, stop.
3. **From prior analysis** → skip 0–3, run 4–10.
4. **Update/fold-in** (existing skill + new sources) → 0,1,1.5,2 then 5 + fold-in workflow.

## Step order (details in `references/upstream-SKILL.md`)

- 0 out-of-scope check · 1 validate input · 1.5 content type (technical vs text) · 2 extract · 2.5 cost estimate · 2.6 REPL access for >50k-token books · 3 structure analysis · 4 ask purpose · 5 name · 6 dirs · 7 chapter summaries · 8 glossary/patterns/cheatsheet · 9 master SKILL.md · 9.5 scan · 10 cleanup · 11 optional publish.
- Large book: never read `full_text.txt` whole. `grep -n` chapter offsets, then read `offset`/`limit` windows only (§Step 2.6).

## When it's useless

Judge by goal, not genre. Novel, textbook, and reader can all yield excellent procedure — `raphael` came out of a novel. The only material that converts to nothing is a book with no reusable procedure in it and nothing worth consulting twice; then reading the page is cheaper than distilling it. When the conversion target is unclear, ask what the generated skill should let me *do*, not what the book is about.

## Where the generated skill goes

`~/.raphael/skills/<category>/<slug>/` — category must be an existing one (see `skills_list`), slug lowercase-hyphen. Mine, not upstream's:

- Generated `SKILL.md` ≤200 lines / 14k chars. Chapters, glossary, patterns go in `references/` and load on demand.
- Keep the extractor workdir out of the skill dir; the skill holds only its own files.
- Do not copy source documents or PII into the skill.
