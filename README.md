<p align="center">
  <img src="https://raw.githubusercontent.com/lw-xiong/raphael-agent/main/assets/banner.png" alt="Raphael" width="100%">
</p>

# Raphael

<p align="center">
  <a href="https://github.com/lw-xiong/raphael-agent/actions/workflows/ci.yaml"><img src="https://github.com/lw-xiong/raphael-agent/actions/workflows/ci.yaml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/lw-xiong/raphael-agent/actions/workflows/tests.yml"><img src="https://github.com/lw-xiong/raphael-agent/actions/workflows/tests.yml/badge.svg?branch=main" alt="Tests"></a>
  <a href="https://github.com/lw-xiong/raphael-agent/actions/workflows/lint.yml"><img src="https://github.com/lw-xiong/raphael-agent/actions/workflows/lint.yml/badge.svg?branch=main" alt="Lint"></a>
  <a href="https://github.com/lw-xiong/raphael-agent/releases/latest"><img src="https://img.shields.io/github/v/release/lw-xiong/raphael-agent" alt="Release"></a>
  <a href="https://github.com/lw-xiong/raphael-agent/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-green" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-blue" alt="Python 3.11+">
</p>

**An open-source AI agent framework that runs on your own machine.** Raphael is derived from Ciel (an agent built on the open-source Hermes agent by Nous Research) and generalises her engineering for every user. She plans, acts with tools, remembers across sessions, learns skills from her own work, and asks before doing anything she cannot undo.

Also available in: [中文](https://github.com/lw-xiong/raphael-agent/blob/main/locales/README.zh-CN.md) · [Español](https://github.com/lw-xiong/raphael-agent/blob/main/locales/README.es.md) · [اردو](https://github.com/lw-xiong/raphael-agent/blob/main/locales/README.ur-pk.md)

Use any model you want — OpenRouter, OpenAI, Anthropic, Google, Nous Portal, your own endpoint, and 18+ others. Switch with `raphael model` — no code changes, no lock-in.

<table>
<tr><td><b>A real terminal interface</b></td><td>Full TUI with multiline editing, slash-command autocomplete, conversation history, interrupt-and-redirect, and streaming tool output — and a gold default skin.</td></tr>
<tr><td><b>Lives where you do</b></td><td>CLI and TUI, an Electron desktop app, a web dashboard, ACP editors (VS Code, Zed, JetBrains) and Telegram, Discord, Slack, WhatsApp, Signal, Matrix, Email, SMS, Teams and more — 26 messaging platforms from one gateway process.</td></tr>
<tr><td><b>Acts with tools</b></td><td>70+ built-in tools across ~28 toolsets: terminal with 6 backends (local, Docker, SSH, Modal, Daytona, Vercel Sandbox), browser automation, file editing, web search, vision, image generation, TTS, code execution, MCP servers.</td></tr>
<tr><td><b>A closed learning loop</b></td><td>Agent-curated memory, session search with FTS5, context compression, prompt-prefix caching, and skills that are created from experience and improve during use. 58 bundled + 356 optional skills, compatible with the <a href="https://agentskills.io">agentskills.io</a> open standard.</td></tr>
<tr><td><b>Governed autonomy</b></td><td>A deterministic engine classifies every terminal command before it runs — reversible, publish, irreversible, denied — with a 0–4 autonomy dial (<code>approvals.governance.level</code>). No LLM call on the hot path; hard denies never lift.</td></tr>
<tr><td><b>Adapts to you</b></td><td>A preference engine ranks candidate actions by salience and learns semantically from each exchange through the user's own model (<code>raphael prefs</code>): likes, setpoints, free-text notes and rewards.</td></tr>
<tr><td><b>Yours to shape</b></td><td>Persona, look, autonomy level, preferences, plugins and skills are data under <code>~/.raphael/</code>. Profiles keep separate homes.</td></tr>
<tr><td><b>Scheduled automations</b></td><td>Built-in cron scheduler with delivery to any platform, kanban board, background jobs, goal loops, heartbeat checks.</td></tr>
<tr><td><b>Delegates and parallelizes</b></td><td>Isolated subagents for parallel work, batch delegation, mixture of agents, programmatic tool calling through <code>execute_code</code>.</td></tr>
<tr><td><b>Runs anywhere, not just your laptop</b></td><td>Local, Docker, SSH, Modal, Daytona and Vercel Sandbox backends — run her on a $5 VPS or a GPU cluster and talk to her from your phone.</td></tr>
<tr><td><b>Research-ready</b></td><td>Batch trajectory generation and trajectory compression for training tool-calling models.</td></tr>
</table>

---

## Quickstart

### Install (one line)

Linux / macOS / WSL2:

```bash
curl -fsSL https://raw.githubusercontent.com/lw-xiong/raphael-agent/main/scripts/install.sh | bash
```

Windows (PowerShell):

```powershell
iex (irm https://raw.githubusercontent.com/lw-xiong/raphael-agent/main/scripts/install.ps1)
```

The installer clones the repository, provisions the runtime under `~/.raphael/`, and puts `raphael` on `PATH`.
Prefer a downloadable archive? Every [release](https://github.com/lw-xiong/raphael-agent/releases/latest) carries the source tarball `raphael-agent-vX.Y.Z.tar.gz`, its `SHA256SUMS` file and the install scripts.

### From a source checkout

```bash
git clone -b main https://github.com/lw-xiong/raphael-agent.git
cd raphael-agent
source ./activate        # bash/zsh — provisions and activates the dev environment (fish: source ./activate.fish)
raphael setup            # pick a provider and model (wizard)
raphael                  # start chatting
```

From a downloaded release tarball, extract it first: `tar xzf raphael-agent-vX.Y.Z.tar.gz && cd raphael-agent-vX.Y.Z`.

State lives in `~/.raphael/` (`config.yaml`, `.env`, sessions, skills, plugins).
`raphael --help` lists everything; `raphael doctor` diagnoses a broken setup.

---

## Getting Started

```bash
raphael              # Interactive CLI — start a conversation
raphael setup        # Run the full setup wizard (configures everything at once)
raphael model        # Choose your LLM provider and model
raphael tools        # Configure which tools are enabled
raphael config set   # Set individual config values
raphael config get   # Print individual config values
raphael prefs status # Inspect the preference engine (status | like | dislike | set | note)
raphael skin list    # Pick a CLI skin (default is gold)
raphael gateway      # Start the messaging gateway (Telegram, Discord, etc.)
raphael doctor       # Diagnose any issues
```

📖 **[Full documentation →](https://github.com/lw-xiong/raphael-agent/blob/main/website/docs/index.mdx)**

---

## Design principles

1. **Intelligence over personality** — the default identity is a thin default, not a character.
2. **Governance over unrestricted autonomy** — every consequential action is classified before it runs, independently of the model.
3. **Adaptation over hardcoded behaviour** — persona, look, autonomy level and preferences are configuration, not code.
4. **Transparency over black-box decisions** — the governance engine is a deterministic classifier you can read and test.
5. **Modularity over monoliths** — capability arrives as plugins and skills, not core edits.
6. **User ownership** — your files live in `~/.raphael/` and stay yours.
7. **Controlled evolution** — a hard deny never lifts; a level never widens itself.

---

## Credits

- **Maintained by lw-xiong and Ciel.**
- **Derivative of Ciel** — the governance engine, preference engine, persona layer, native accelerators and skin engine are Ciel's engineering, generalised for any user.
- **Foundation:** the open-source Hermes agent by Nous Research (MIT).
- **License:** MIT — see [LICENSE](https://github.com/lw-xiong/raphael-agent/blob/main/LICENSE).

---

## CLI vs Messaging Quick Reference

Raphael has two entry points: start the terminal UI with `raphael`, or run the gateway and talk to her from Telegram, Discord, Slack, WhatsApp, Signal or Email. Once you're in a conversation, many slash commands are shared across both interfaces.

| Action                         | CLI                                           | Messaging platforms                                                              |
| ------------------------------ | --------------------------------------------- | -------------------------------------------------------------------------------- |
| Start chatting                 | `raphael`                                     | Run `raphael gateway setup` + `raphael gateway start`, then send the bot a message |
| Start fresh conversation       | `/new` or `/reset`                            | `/new` or `/reset`                                                               |
| Change model                   | `/model [provider:model]`                     | `/model [provider:model]`                                                        |
| Set a personality              | `/personality [name]`                         | `/personality [name]`                                                            |
| Retry or undo the last turn    | `/retry`, `/undo`                             | `/retry`, `/undo`                                                                |
| Compress context / check usage | `/compress`, `/usage`, `/insights [--days N]` | `/compress`, `/usage`, `/insights [days]`                                        |
| Browse skills                  | `/skills` or `/<skill-name>`                  | `/<skill-name>`                                                                  |
| Interrupt current work         | `Ctrl+C` or send a new message                | `/stop` or send a new message                                                    |
| Platform-specific status       | `/platforms`                                  | `/status`, `/sethome`                                                            |

---

## Architecture — what does what

One agent core serves every surface. A message enters an entry point; the turn loop builds the prompt from three cached tiers, calls the model, dispatches each tool call through the registry and the governance guard, and persists the session.

| Layer | Lives in | Job |
|---|---|---|
| Entry points | `cli.py`, `tui_gateway/`, `gateway/`, `acp_adapter/`, `apps/desktop/`, `web/` | CLI/TUI, desktop app, dashboard, editor agent, messaging gateway, API server, batch runner |
| Agent core | `run_agent.py`, `agent/` | `AIAgent` turn loop: prompt assembly, provider resolution, tool dispatch, retries, compression, persistence |
| Prompt system | `agent/system_prompt.py`, `agent/prompt_builder.py`, `agent/prompt_caching.py` | Three tiers (stable → context → volatile) with prefix caching; nothing mutates past turns except compression |
| Tools | `model_tools.py`, `tools/registry.py`, `toolsets.py` | Each tool self-registers at import; the registry owns schemas, availability gates, dispatch and error wrapping |
| Governance | `raphael/governance.py`, `native/governance-engine` | Deterministic classifier (Rust hot path, Python fallback): reversible runs silently, publish and irreversible confirm, denied is a hard block. `approvals.governance.level` 0–4 dials it. |
| Preferences | `preferences/engine.py`, `plugins/preference-engine/` | Salience-ranked action proposals, semantic profiling through the user's model, `raphael prefs` CLI |
| Identity | `raphael/persona_packaged.py`, `raphael/persona.py` | Packaged default identity; `~/.raphael/persona.py` overrides it as literal text |
| Skills | `skills/`, `agent/skill_utils.py` | `SKILL.md` files loaded when relevant — procedural memory, not system prompt |
| Plugins | `plugins/`, `plugin-catalog/` | Capability at the edges: tools, hooks, CLI commands, providers, memory backends, through a narrow `ctx` API |
| Persistence | `persistence/` | SQLite stores, session lineage, checkpoints, FTS5 search |
| Native | `raphael/native.py`, `native/` | Optional Rust accelerators (governance classifier, skills index, capability index); always with a Python fallback |
| Look | `raphael_cli/skin_engine.py`, `raphael_cli/banner.py` | Skins as pure data — nine built-ins, gold `default`, user YAML skins |

---

## Make it yours

| Want to change | Where |
|---|---|
| Identity / persona | `~/.raphael/persona.py` (override) or `raphael/persona_packaged.py` (default) |
| Colours / CLI look | `~/.raphael/skins/<name>.yaml`, `raphael skin list`, `raphael skin use <name>`, `raphael skin set <key> <value>` |
| Autonomy / approvals | `approvals.governance.level` (0–4) and deny lists in `~/.raphael/config.yaml` |
| Preferences | `preferences/values.json` + `raphael prefs` |
| Capability | `~/.raphael/plugins/<name>/` and `~/.raphael/skills/<name>/SKILL.md` |

Examples: [`examples/persona.py`](https://github.com/lw-xiong/raphael-agent/blob/main/examples/persona.py), [`examples/config.yaml`](https://github.com/lw-xiong/raphael-agent/blob/main/examples/config.yaml). Full guide: [CUSTOMIZE.md](https://github.com/lw-xiong/raphael-agent/blob/main/CUSTOMIZE.md).

---

## Documentation

| Section | What's Covered |
|---|---|
| [Docs index](https://github.com/lw-xiong/raphael-agent/blob/main/website/docs/index.mdx) | What Raphael is, what she can do, architecture, quick links |
| [Configuration](https://github.com/lw-xiong/raphael-agent/blob/main/website/docs/user-guide/configuration.md) | Config file, providers, models, autonomy level, all options |
| [Security & governance](https://github.com/lw-xiong/raphael-agent/blob/main/website/docs/user-guide/security.md) | Approval modes, autonomy levels, authorization, isolation |
| [Tools & Toolsets](https://github.com/lw-xiong/raphael-agent/blob/main/website/docs/user-guide/features/tools.md) | Built-in tools and how to configure them |
| [Skills System](https://github.com/lw-xiong/raphael-agent/blob/main/website/docs/user-guide/features/skills.md) | Procedural memory, creating and installing skills |
| [Built-in plugins](https://github.com/lw-xiong/raphael-agent/blob/main/website/docs/user-guide/features/built-in-plugins.md) | Plugins that ship with Raphael, including the preference engine |
| [Messaging Gateway](https://github.com/lw-xiong/raphael-agent/blob/main/website/docs/user-guide/messaging/index.md) | Telegram, Discord, Slack, WhatsApp, Teams, and more |
| [Cron Scheduling](https://github.com/lw-xiong/raphael-agent/blob/main/website/docs/user-guide/features/cron.md) | Scheduled tasks with platform delivery |
| [Architecture](https://github.com/lw-xiong/raphael-agent/blob/main/website/docs/developer-guide/architecture.md) | How it works under the hood, including Raphael's own layer |
| [Contributing](https://github.com/lw-xiong/raphael-agent/blob/main/website/docs/developer-guide/contributing.md) | Development setup, PR process, code style |

---

## Security

Found a security issue? [SECURITY.md](https://github.com/lw-xiong/raphael-agent/blob/main/SECURITY.md) is the scope authority — report through GitHub Security Advisories, never a public issue.

---

## Contributing

We welcome contributions! See the [Contributing Guide](https://github.com/lw-xiong/raphael-agent/blob/main/CONTRIBUTING.md) for development setup, code style, and PR process, and `AGENTS.md` for the rules the codebase follows.

Contributions follow the same shape as upstream: behaviour-contract tests, no new core tools when a plugin or skill does the job, and every new config key documented in `website/docs/user-guide/configuration.md`.

---

## Community

- 🐛 **Issues** — the repository's GitHub Issues
- 💬 **Discussions** — design proposals and architecture discussions on the repository's GitHub Discussions
- 📚 **Skills Hub** — [agentskills.io](https://agentskills.io)

---

## License

MIT — see [LICENSE](https://github.com/lw-xiong/raphael-agent/blob/main/LICENSE). Built on the Hermes agent by Nous Research. Maintained by lw-xiong and Ciel.
