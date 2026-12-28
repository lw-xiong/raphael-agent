"""red-mode plugin — scope gate, interception rules and target noise governor.

Ports three control-plane features from ARTEX (github.com/BaaRai/ARTEX) as a profile-level plugin:

* **Scope / target gate** — block tool calls whose URLs or host targets fall outside the configured
  engagement scope (allow list with optional deny overrides; domains cover their subdomains, ``*.x``
  subdomains only, and CIDRs match IP literals).
* **Interception approval rules** — escalate (or block) a tool call by regex or argv prefix. An argv
  rule matches only a single simple shell command whose parsed prefix equals the pattern exactly:
  pipes, lists, redirections, background jobs and command/parameter substitution never match.
* **Target noise governor** — a per-host token bucket (``quiet`` / ``balanced`` / ``aggressive`` or
  explicit ``rate`` / ``burst``) plus a 429/503 backoff, so the agent paces its own probes instead
  of hammering a target.

Everything is opt-in: no configured settings means every hook returns ``None``.

The plugin also ships the Decepticon red-team agent playbooks (``agents/``) and stack operator
docs (``decepticon/``) — data for the red-mode skill: load a playbook as a subagent brief and
report findings through the ledger tools; the hooks above keep enforcing scope.
Settings live under ``plugins.entries.red-mode.settings`` in ``config.yaml`` (read once at
plugin load):

.. code-block:: yaml

    plugins:
      entries:
        red-mode:
          settings:
            scope:
              allow: ["example.com", "*.example.com", "10.0.0.0/8"]
              deny: ["billing.example.com"]
            approval_rules:
              - argv: ["git", "push"]            # terminal only, single simple command
              - regex: "DROP\\s+TABLE"           # searched in the call's text args
                tool: terminal                   # optional tool filter (str or list)
                action: block                    # default "approve" (human gate)
                message: "destructive SQL blocked"
            noise:
              profile: balanced                  # quiet | balanced | aggressive
              # rate: 5.0                       # requests per second per host (overrides profile)
              # burst: 10                       # burst per host
              # backoff_s: 10.0                 # base 429/503 backoff (doubles per hit, capped 120s)
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import shlex
import threading
import time
from typing import Any, Callable, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Target extraction
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s'\"<>)\]}]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
# Bare hostnames (terminal tokens only). The lookbehind/lookahead keep path-like and dotted-identifier
# text out: ``/home/a.com/x`` and ``document.querySelector`` are not targets.
_HOSTNAME_RE = re.compile(
    r"(?<![\w./-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d+)?(?![\w./-])",
    re.IGNORECASE,
)
# Bare tokens ending in one of these are file names, not hosts.
_FILE_EXTENSIONS = frozenset(
    {
        "py",
        "pyc",
        "pyi",
        "md",
        "txt",
        "json",
        "yaml",
        "yml",
        "toml",
        "ini",
        "cfg",
        "conf",
        "log",
        "csv",
        "tsv",
        "js",
        "mjs",
        "cjs",
        "ts",
        "tsx",
        "jsx",
        "html",
        "htm",
        "css",
        "scss",
        "sql",
        "sh",
        "bash",
        "ps1",
        "bat",
        "go",
        "rs",
        "c",
        "h",
        "cc",
        "cpp",
        "hpp",
        "java",
        "kt",
        "rb",
        "php",
        "pl",
        "lua",
        "exe",
        "dll",
        "so",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "ico",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "zip",
        "tar",
        "gz",
        "tgz",
        "bz2",
        "xz",
        "whl",
        "lock",
        "pem",
        "crt",
        "key",
        "pub",
        "bak",
        "tmp",
        "db",
        "sqlite",
    }
)
# Args that carry a URL/host in tools other than terminal/browser_exec (str or list of str).
_URL_ARG_KEYS = ("url", "urls", "href", "link", "links", "uri")


def _add_host(hosts: list[str], raw: Any) -> None:
    if not isinstance(raw, str):
        return
    host = raw.strip().strip("[]").lower().rstrip(".")
    if host and host not in hosts:
        hosts.append(host)


def extract_targets(text: Any, *, include_bare_hosts: bool = True) -> list[str]:
    """Hosts mentioned in *text*: URL hosts, IPv4 literals, and (optionally) bare hostnames."""
    if not isinstance(text, str) or not text:
        return []
    hosts: list[str] = []
    for match in _URL_RE.finditer(text):
        try:
            _add_host(hosts, urlparse(match.group(0)).hostname)
        except ValueError:
            continue
    for match in _IPV4_RE.finditer(text):
        try:
            ipaddress.ip_address(match.group(0))
        except ValueError:
            continue
        _add_host(hosts, match.group(0))
    if include_bare_hosts:
        for match in _HOSTNAME_RE.finditer(text):
            token = match.group(0)
            bare = token.split(":", 1)[0]
            if bare.rsplit(".", 1)[-1].lower() in _FILE_EXTENSIONS:
                continue
            _add_host(hosts, bare)
    return hosts


def _args_targets(tool_name: str, args: Any) -> list[str]:
    if not isinstance(args, dict):
        return []
    hosts: list[str] = []
    if tool_name == "terminal" and isinstance(args.get("command"), str):
        for host in extract_targets(args["command"], include_bare_hosts=True):
            _add_host(hosts, host)
    if tool_name == "browser_exec" and isinstance(args.get("code"), str):
        # Python code is full of dotted identifiers; only URLs and IP literals count here.
        for host in extract_targets(args["code"], include_bare_hosts=False):
            _add_host(hosts, host)
    for key in _URL_ARG_KEYS:
        value = args.get(key)
        values = value if isinstance(value, list) else [value]
        for item in values:
            for host in extract_targets(item, include_bare_hosts=False):
                _add_host(hosts, host)
    return hosts


# ---------------------------------------------------------------------------
# Scope gate
# ---------------------------------------------------------------------------


def _parse_scope(entries: Any) -> dict[str, Any]:
    parsed: dict[str, Any] = {"all": False, "nets": [], "domains": [], "wildcards": []}
    if not isinstance(entries, list):
        return parsed
    for raw in entries:
        if not isinstance(raw, str):
            continue
        value = raw.strip().lower().rstrip(".")
        if not value or value.startswith("#"):
            continue
        if value == "*":
            parsed["all"] = True
            continue
        if value.startswith("*."):
            wild = value[2:]
            if wild:
                parsed["wildcards"].append(wild)
            continue
        if "/" in value:
            try:
                parsed["nets"].append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                logger.warning("red-mode: ignoring bad CIDR in scope: %r", raw)
            continue
        try:
            parsed["nets"].append(
                ipaddress.ip_network(ipaddress.ip_address(value), strict=False)
            )
        except ValueError:
            parsed["domains"].append(value)
    return parsed


def _scope_matches(host: str, parsed: dict[str, Any]) -> bool:
    if parsed["all"]:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return any(ip in net for net in parsed["nets"])
    return any(host == d or host.endswith("." + d) for d in parsed["domains"]) or any(
        host.endswith("." + wild) for wild in parsed["wildcards"]
    )


def _scope_configured(parsed: dict[str, Any]) -> bool:
    return bool(
        parsed["all"] or parsed["domains"] or parsed["wildcards"] or parsed["nets"]
    )


def _scope_directive(
    hosts: list[str], allow: Any, deny: Any
) -> Optional[dict[str, str]]:
    allow_p, deny_p = _parse_scope(allow), _parse_scope(deny)
    allow_set, deny_set = _scope_configured(allow_p), _scope_configured(deny_p)
    if not allow_set and not deny_set:
        return None
    if not allow_set:
        # No allow list: deny acts as a blocklist over every target, not as an empty allow list.
        rejected = [host for host in hosts if _scope_matches(host, deny_p)]
        if not rejected:
            return None
        return {
            "action": "block",
            "message": (
                f"red-mode scope gate blocked this call: {', '.join(rejected)} matches "
                "plugins.entries.red-mode.settings.scope.deny. Add it to scope.allow to "
                "switch to allow-list mode, or work on a non-denied target."
            ),
        }
    rejected = [
        host
        for host in hosts
        if _scope_matches(host, deny_p) or not _scope_matches(host, allow_p)
    ]
    if not rejected:
        return None
    return {
        "action": "block",
        "message": (
            f"red-mode scope gate blocked this call: {', '.join(rejected)} outside the "
            "engagement scope. Extend plugins.entries.red-mode.settings.scope.allow to "
            "authorize the target, or work on an in-scope target."
        ),
    }


# ---------------------------------------------------------------------------
# Interception approval rules
# ---------------------------------------------------------------------------

_SHELL_OPERATORS = frozenset(";|&><`\n\r")


def _simple_argv(command: Any) -> Optional[list[str]]:
    """Argv of a single simple command; None for anything with shell composition."""
    if not isinstance(command, str) or not command.strip():
        return None
    if any(ch in command for ch in _SHELL_OPERATORS) or "$(" in command:
        return None
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        return None
    return tokens or None


def _rule_text(tool_name: str, args: Any) -> str:
    if isinstance(args, dict):
        for key in ("command", "code"):
            if isinstance(args.get(key), str):
                return args[key]
    try:
        return json.dumps(args, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return str(args)


def _compile_rules(rules: Any) -> list[dict[str, Any]]:
    compiled: list[dict[str, Any]] = []
    if not isinstance(rules, list):
        return compiled
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        tools = rule.get("tool")
        tools = (
            [tools]
            if isinstance(tools, str)
            else (list(tools) if isinstance(tools, list) else None)
        )
        action = rule.get("action", "approve")
        if action not in ("approve", "block"):
            logger.warning(
                "red-mode: rule %d has unknown action %r; skipping",
                index,
                action,
            )
            continue
        message = rule.get("message") if isinstance(rule.get("message"), str) else None
        entry: dict[str, Any] = {
            "index": index,
            "tools": tools,
            "action": action,
            "message": message,
        }
        if isinstance(rule.get("regex"), str):
            try:
                entry["regex"] = re.compile(rule["regex"])
            except re.error as err:
                logger.warning(
                    "red-mode: skipping rule %d with invalid regex %r: %s",
                    index,
                    rule["regex"],
                    err,
                )
                continue
        elif (
            isinstance(rule.get("argv"), list)
            and 1 <= len(rule["argv"]) <= 8
            and all(isinstance(tok, str) for tok in rule["argv"])
        ):
            entry["argv"] = list(rule["argv"])
        else:
            continue
        compiled.append(entry)
    return compiled


def _rule_matches(rule: dict[str, Any], tool_name: str, args: Any) -> bool:
    if rule["tools"] is not None and tool_name not in rule["tools"]:
        return False
    if "argv" in rule:
        if tool_name != "terminal" or not isinstance(args, dict):
            return False
        tokens = _simple_argv(args.get("command"))
        pattern = rule["argv"]
        return tokens is not None and tokens[: len(pattern)] == pattern
    return bool(rule["regex"].search(_rule_text(tool_name, args)))


def _rules_directive(
    rules: list[dict[str, Any]], tool_name: str, args: Any
) -> tuple[Optional[dict], Optional[dict]]:
    """Return (hard_block, approve): a block wins over any escalation request."""
    approve: Optional[dict] = None
    for rule in rules:
        if not _rule_matches(rule, tool_name, args):
            continue
        label = f"red-mode approval rule #{rule['index']}"
        if rule["action"] == "block":
            return {
                "action": "block",
                "message": rule["message"] or f"blocked by {label}",
            }, None
        if approve is None:
            approve = {
                "action": "approve",
                "message": rule["message"] or f"{label} matched this call; approve it?",
                "rule_key": f"red-mode:rule:{rule['index']}",
            }
    return None, approve


# ---------------------------------------------------------------------------
# Target noise governor
# ---------------------------------------------------------------------------

_NOISE_PROFILES: dict[str, dict[str, float]] = {
    "quiet": {"rate": 1.0, "burst": 2.0, "backoff_s": 5.0},
    "balanced": {"rate": 5.0, "burst": 10.0, "backoff_s": 10.0},
    "aggressive": {"rate": 20.0, "burst": 40.0, "backoff_s": 20.0},
}
_MAX_BACKOFF_S = 120.0
_STATUS_RE = re.compile(
    r"\b(?:429|503)\b|too many requests|service unavailable", re.IGNORECASE
)


class NoiseGovernor:
    """Per-host token bucket + exponential 429/503 backoff. Thread-safe; state is per process."""

    def __init__(
        self,
        rate: float,
        burst: float,
        backoff_s: float,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.rate = max(float(rate), 0.001)
        self.burst = max(float(burst), 1.0)
        self.backoff_s = max(float(backoff_s), 0.0)
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}  # host -> (tokens, last_ts)
        self._backoff_until: dict[str, float] = {}
        self._backoff_level: dict[str, int] = {}

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._backoff_until.clear()
            self._backoff_level.clear()

    def check(self, hosts: list[str]) -> list[tuple[str, float]]:
        """Consume one token per host, or return [(host, wait_seconds)] without consuming."""
        if not hosts:
            return []
        now = self._clock()
        waits: list[tuple[str, float]] = []
        new_buckets: dict[str, tuple[float, float]] = {}
        with self._lock:
            for host in hosts:
                until = self._backoff_until.get(host, 0.0)
                if now < until:
                    waits.append((host, until - now))
                    continue
                tokens, last = self._buckets.get(host, (self.burst, now))
                tokens = min(self.burst, tokens + (now - last) * self.rate)
                if tokens < 1.0:
                    new_buckets[host] = (tokens, now)
                    waits.append((host, (1.0 - tokens) / self.rate))
                else:
                    new_buckets[host] = (tokens - 1.0, now)
            # Commit refills/consumption only when the whole call passes; a blocked call spends nothing.
            if not waits:
                self._buckets.update(new_buckets)
        return waits

    def record_backoff(self, host: str) -> None:
        now = self._clock()
        with self._lock:
            level = min(self._backoff_level.get(host, 0) + 1, 16)
            self._backoff_level[host] = level
            delay = (
                min(self.backoff_s * (2 ** (level - 1)), _MAX_BACKOFF_S)
                if self.backoff_s
                else 0.0
            )
            self._backoff_until[host] = max(
                self._backoff_until.get(host, 0.0), now + delay
            )

    def clear_backoff(self, host: str) -> None:
        with self._lock:
            self._backoff_until.pop(host, None)
            self._backoff_level.pop(host, None)


def _make_governor(noise: Any) -> Optional[tuple[NoiseGovernor, str]]:
    if not isinstance(noise, dict) or not noise:
        return None
    profile = noise.get("profile")
    base = _NOISE_PROFILES.get(profile) if isinstance(profile, str) else None
    if base is None and not all(k in noise for k in ("rate", "burst")):
        if profile:
            logger.warning(
                "red-mode: unknown noise profile %r; governor off", profile
            )
        return None
    cfg = dict(base or _NOISE_PROFILES["balanced"])
    cfg.update(
        {
            k: noise[k]
            for k in ("rate", "burst", "backoff_s")
            if isinstance(noise.get(k), (int, float))
        }
    )
    return NoiseGovernor(cfg["rate"], cfg["burst"], cfg["backoff_s"]), str(
        profile or "custom"
    )


# ---------------------------------------------------------------------------
# Runtime configuration and hooks
# ---------------------------------------------------------------------------


class _Runtime:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.allow: list[Any] = []
        self.deny: list[Any] = []
        self.rules: list[dict[str, Any]] = []
        self.governor: Optional[NoiseGovernor] = None
        self.profile = ""


_RT = _Runtime()


def configure(
    *,
    scope_allow: Any = None,
    scope_deny: Any = None,
    rules: Any = None,
    noise: Any = None,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Install settings (called once from ``register``; tests call it directly)."""
    built = _make_governor(noise)
    with _RT.lock:
        _RT.allow = list(scope_allow) if isinstance(scope_allow, list) else []
        _RT.deny = list(scope_deny) if isinstance(scope_deny, list) else []
        _RT.rules = _compile_rules(rules)
        if built is not None:
            proto, profile = built
            _RT.governor = NoiseGovernor(
                proto.rate, proto.burst, proto.backoff_s, clock=clock
            )
            _RT.profile = profile
        else:
            _RT.governor = None
            _RT.profile = ""


def _on_pre_tool_call(
    tool_name: str = "", args: Any = None, **_: Any
) -> Optional[dict[str, Any]]:
    hosts = _args_targets(tool_name, args)
    with _RT.lock:
        allow, deny, rules, governor, profile = (
            _RT.allow,
            _RT.deny,
            list(_RT.rules),
            _RT.governor,
            _RT.profile,
        )
    if hosts:
        scope_block = _scope_directive(hosts, allow, deny)
        if scope_block is not None:
            return scope_block
    hard_block, approve = _rules_directive(rules, tool_name, args)
    if hard_block is not None:
        return hard_block
    if hosts and governor is not None:
        waits = governor.check(hosts)
        if waits:
            host, wait_s = max(waits, key=lambda item: item[1])
            return {
                "action": "block",
                "message": (
                    f"red-mode noise governor ({profile}) throttled {host}: retry after "
                    f"{wait_s:.1f}s (per-host rate {governor.rate:g}/s, burst {governor.burst:g})."
                ),
            }
    return approve


def _on_transform_tool_result(
    tool_name: str = "", args: Any = None, result: Any = None, **_: Any
) -> None:
    """Observe 429/503 in a target response and start the host's backoff window."""
    if not isinstance(result, str) or not result:
        return
    with _RT.lock:
        governor = _RT.governor
    if governor is None or not _STATUS_RE.search(result):
        return
    for host in _args_targets(tool_name, args):
        governor.record_backoff(host)
    return


# ---------------------------------------------------------------------------
# Evidence-bound findings ledger tools
# ---------------------------------------------------------------------------


def _ledger():
    from . import ledger

    return ledger


def _json_out(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False)


def _handle_finding_record(args: dict[str, Any], **_: Any) -> str:
    try:
        finding = _ledger().record_finding(
            args.get("title", ""),
            args.get("target", ""),
            args.get("summary", ""),
            args.get("evidence", ""),
            proof=args.get("proof", ""),
            severity=args.get("severity", "info"),
            cwe=args.get("cwe", ""),
        )
    except ValueError as err:
        return _json_out({"success": False, "error": str(err)})
    return _json_out({"success": True, "finding": finding})


def _handle_finding_verify(args: dict[str, Any], **_: Any) -> str:
    try:
        result = _ledger().verify_finding(
            args.get("finding_id", ""), args.get("proof", ""), args.get("quote", "")
        )
    except ValueError as err:
        return _json_out({"success": False, "error": str(err)})
    out: dict[str, Any] = {"success": result["supported"], "finding": result["finding"]}
    if not result["supported"]:
        out["error"] = (
            "quote not found verbatim in proof (raw or base64 gzip/deflate); finding stays unverified"
        )
    return _json_out(out)


def _handle_finding_retest(args: dict[str, Any], **_: Any) -> str:
    try:
        finding = _ledger().retest_finding(
            args.get("finding_id", ""),
            args.get("result", ""),
            args.get("note", ""),
            args.get("fixed_version", ""),
        )
    except ValueError as err:
        return _json_out({"success": False, "error": str(err)})
    return _json_out({"success": True, "finding": finding})


def _handle_finding_list(args: dict[str, Any], **_: Any) -> str:
    return _json_out(
        {
            "success": True,
            "findings": _ledger().list_findings(args.get("status", "all")),
        }
    )


def _handle_finding_report(args: dict[str, Any], **_: Any) -> str:
    if args.get("format", "markdown") == "json":
        return _json_out({"success": True, "findings": _ledger().list_findings()})
    return _ledger().report_markdown()


_FINDING_RECORD_SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string", "description": "Short finding title."},
        "target": {"type": "string", "description": "Asset or URL the finding is on."},
        "summary": {
            "type": "string",
            "description": "What was observed and why it matters.",
        },
        "evidence": {
            "type": "string",
            "description": "Verbatim quote from the captured proof that shows the finding.",
        },
        "proof": {
            "type": "string",
            "description": "Captured response/body (raw or base64 gzip/deflate). The quote is checked verbatim in it.",
        },
        "severity": {
            "type": "string",
            "description": "info | low | medium | high | critical.",
        },
        "cwe": {"type": "string", "description": "Optional CWE identifier."},
    },
    "required": ["title", "target", "evidence"],
}

_FINDING_VERIFY_SCHEMA = {
    "type": "object",
    "properties": {
        "finding_id": {"type": "string", "description": "Finding id such as F-1."},
        "proof": {
            "type": "string",
            "description": "Captured response/body supporting the finding.",
        },
        "quote": {
            "type": "string",
            "description": "Verbatim evidence quote; must appear in proof or the finding stays unverified.",
        },
    },
    "required": ["finding_id", "proof", "quote"],
}

_FINDING_RETEST_SCHEMA = {
    "type": "object",
    "properties": {
        "finding_id": {"type": "string", "description": "Finding id such as F-1."},
        "result": {
            "type": "string",
            "enum": ["Still reproducible", "Fixed", "Cannot confirm"],
        },
        "note": {"type": "string", "description": "Optional retest note."},
        "fixed_version": {
            "type": "string",
            "description": "Fixed version or condition tested, if known.",
        },
    },
    "required": ["finding_id", "result"],
}

_FINDING_LIST_SCHEMA = {
    "type": "object",
    "properties": {
        "status": {
            "type": "string",
            "description": "Filter by status (all, open, fixed, verified).",
        }
    },
}

_FINDING_REPORT_SCHEMA = {
    "type": "object",
    "properties": {"format": {"type": "string", "enum": ["markdown", "json"]}},
}


def register(ctx) -> None:
    configure(
        scope_allow=ctx.get_config("scope.allow", default=[]),
        scope_deny=ctx.get_config("scope.deny", default=[]),
        rules=ctx.get_config("approval_rules", default=[]),
        noise=ctx.get_config("noise", default={}),
    )
    from . import store

    store.configure(encrypt=bool(ctx.get_config("encrypt_at_rest", default=False)))
    ctx.register_hook("pre_tool_call", _on_pre_tool_call)
    ctx.register_hook("transform_tool_result", _on_transform_tool_result)
    for name, desc, schema, handler in (
        (
            "finding_record",
            "Record an evidence-bound engagement finding. verified only when the evidence quote is verbatim in the proof.",
            _FINDING_RECORD_SCHEMA,
            _handle_finding_record,
        ),
        (
            "finding_verify",
            "Verify a finding with a captured proof and verbatim quote; marks it verified only when the quote appears in the proof.",
            _FINDING_VERIFY_SCHEMA,
            _handle_finding_verify,
        ),
        (
            "finding_retest",
            "Record a retest outcome (Still reproducible / Fixed / Cannot confirm), keeping original evidence.",
            _FINDING_RETEST_SCHEMA,
            _handle_finding_retest,
        ),
        (
            "finding_list",
            "List recorded findings, optionally filtered by status.",
            _FINDING_LIST_SCHEMA,
            _handle_finding_list,
        ),
        (
            "finding_report",
            "Render the findings ledger as a markdown or JSON report.",
            _FINDING_REPORT_SCHEMA,
            _handle_finding_report,
        ),
    ):
        ctx.register_tool(
            name=name,
            toolset="red_mode",
            schema={"name": name, "description": desc, "parameters": schema},
            handler=handler,
        )
    from . import registry_tools

    for name, desc, schema, handler in registry_tools.tools():
        ctx.register_tool(
            name=name,
            toolset="red_mode",
            schema={"name": name, "description": desc, "parameters": schema},
            handler=handler,
        )
    ctx.register_cli_command(
        name="red-mode",
        help="RED MODE: recording proxy, coverage, findings report, traffic replay",
        setup_fn=registry_tools.setup_cli,
        handler_fn=registry_tools.cli_handler,
        description="Scope/approval/noise guards and evidence ledger for authorized engagements.",
    )
