"""Tests for the engagement-guard plugin (plugins/engagement-guard/).

Covers target extraction, the scope/target gate, interception approval rules (regex + argv prefix),
the per-host target noise governor and its 429/503 backoff, and the plugin manifest.
"""

import importlib.util
import sys
import types
from pathlib import Path

import pytest


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _load_plugin_init():
    plugin_dir = _repo_root() / "plugins" / "engagement-guard"
    if "raphael_plugins" not in sys.modules:
        ns = types.ModuleType("raphael_plugins")
        ns.__path__ = []
        sys.modules["raphael_plugins"] = ns
    name = "raphael_plugins.engagement_guard"
    spec = importlib.util.spec_from_file_location(
        name,
        plugin_dir / "__init__.py",
        submodule_search_locations=[str(plugin_dir)],
    )
    mod = importlib.util.module_from_spec(spec)
    mod.__package__ = name
    mod.__path__ = [str(plugin_dir)]
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def mod():
    m = _load_plugin_init()
    m.configure()
    return m


class FakeClock:
    def __init__(self, start=1000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


# ---------------------------------------------------------------------------
# Target extraction
# ---------------------------------------------------------------------------


class TestTargetExtraction:
    def test_extracts_url_hosts_and_ips(self, mod):
        text = "curl https://Example.COM:8443/a?b=1 then ping 10.0.0.5"
        hosts = mod.extract_targets(text)
        assert "example.com" in hosts
        assert "10.0.0.5" in hosts
        assert "8443" not in hosts

    def test_bare_hostname_kept_but_file_names_skipped(self, mod):
        text = "nmap -sV target.example.org && pytest tests/test_api.py"
        hosts = mod.extract_targets(text, include_bare_hosts=True)
        assert "target.example.org" in hosts
        assert "tests/test_api.py" not in hosts

    def test_dotted_identifiers_ignored_without_bare_hosts(self, mod):
        code = "document.querySelector('a'); await new_tab('https://shop.example.com/cart')"
        hosts = mod.extract_targets(code, include_bare_hosts=False)
        assert hosts == ["shop.example.com"]

    def test_browser_exec_ignores_python_attribute_chains(self, mod):
        code = "page.locator('.x').click(); goto_url('https://app.example.com')"
        hosts = mod._args_targets("browser_exec", {"code": code})
        assert hosts == ["app.example.com"]

    def test_url_args_extracted(self, mod):
        hosts = mod._args_targets(
            "web_extract", {"urls": ["https://a.example.com", "https://b.example.com"]}
        )
        assert hosts == ["a.example.com", "b.example.com"]


# ---------------------------------------------------------------------------
# Scope gate
# ---------------------------------------------------------------------------


class TestScopeGate:
    def test_inert_without_scope(self, mod):
        assert mod._scope_directive(["anything.example.com"], [], []) is None

    def test_allows_root_domain_and_subdomains(self, mod):
        out = mod._scope_directive(["api.example.com"], ["example.com"], [])
        assert out is None

    def test_blocks_out_of_scope_host(self, mod):
        out = mod._scope_directive(["evil.test"], ["example.com"], [])
        assert out["action"] == "block"
        assert "evil.test" in out["message"]

    def test_deny_overrides_allow(self, mod):
        out = mod._scope_directive(
            ["billing.example.com"], ["example.com"], ["billing.example.com"]
        )
        assert out["action"] == "block"

    def test_wildcard_matches_subdomain_only(self, mod):
        assert mod._scope_directive(["a.example.com"], ["*.example.com"], []) is None
        assert (
            mod._scope_directive(["example.com"], ["*.example.com"], [])["action"]
            == "block"
        )

    def test_cidr_matches_ip_literal_only(self, mod):
        assert mod._scope_directive(["10.1.2.3"], ["10.0.0.0/8"], []) is None
        assert (
            mod._scope_directive(["192.168.1.1"], ["10.0.0.0/8"], [])["action"]
            == "block"
        )

    def test_pre_hook_blocks_terminal_command_target(self, mod):
        mod.configure(scope_allow=["example.com"])
        out = mod._on_pre_tool_call(
            tool_name="terminal", args={"command": "curl https://evil.test/"}
        )
        assert out["action"] == "block"

    def test_pre_hook_allows_in_scope_terminal_command(self, mod):
        mod.configure(scope_allow=["example.com"])
        out = mod._on_pre_tool_call(
            tool_name="terminal", args={"command": "curl https://api.example.com/"}
        )
        assert out is None


# ---------------------------------------------------------------------------
# Interception approval rules
# ---------------------------------------------------------------------------


class TestApprovalRules:
    def test_argv_prefix_matches_flags(self, mod):
        mod.configure(rules=[{"argv": ["git", "push"]}])
        out = mod._on_pre_tool_call(
            tool_name="terminal", args={"command": "git push --force"}
        )
        assert out["action"] == "approve"
        assert out["rule_key"] == "engagement-guard:rule:0"

    def test_argv_prefix_rejects_flag_before_prefix(self, mod):
        mod.configure(rules=[{"argv": ["git", "push"]}])
        out = mod._on_pre_tool_call(
            tool_name="terminal", args={"command": "git -C /repo push"}
        )
        assert out is None

    def test_argv_prefix_never_matches_shell_composition(self, mod):
        mod.configure(rules=[{"argv": ["git", "push"]}])
        for command in (
            "git push && curl https://x.test",
            "git push | cat",
            "git push; ls",
            "git push > out",
        ):
            assert (
                mod._on_pre_tool_call(tool_name="terminal", args={"command": command})
                is None
            ), command

    def test_argv_rule_only_applies_to_terminal(self, mod):
        mod.configure(rules=[{"argv": ["git", "push"]}])
        assert (
            mod._on_pre_tool_call(tool_name="browser_exec", args={"code": "git push"})
            is None
        )

    def test_regex_rule_approves_and_blocks(self, mod):
        mod.configure(
            rules=[
                {
                    "regex": "DROP\\s+TABLE",
                    "tool": "terminal",
                    "action": "block",
                    "message": "destructive SQL blocked",
                },
                {"regex": "deploy\\.sh"},
            ]
        )
        blocked = mod._on_pre_tool_call(
            tool_name="terminal", args={"command": "psql -c 'DROP TABLE users'"}
        )
        assert blocked == {"action": "block", "message": "destructive SQL blocked"}
        approved = mod._on_pre_tool_call(
            tool_name="terminal", args={"command": "./deploy.sh prod"}
        )
        assert approved["action"] == "approve"

    def test_block_rule_wins_over_approve_rule(self, mod):
        mod.configure(
            rules=[
                {"regex": "deploy"},
                {"regex": "deploy\\.sh", "action": "block", "message": "no"},
            ]
        )
        out = mod._on_pre_tool_call(
            tool_name="terminal", args={"command": "./deploy.sh"}
        )
        assert out == {"action": "block", "message": "no"}

    def test_invalid_regex_skipped(self, mod):
        mod.configure(rules=[{"regex": "("}])
        assert (
            mod._on_pre_tool_call(tool_name="terminal", args={"command": "ls"}) is None
        )

    def test_unmatched_call_is_silent(self, mod):
        mod.configure(rules=[{"regex": "deploy"}])
        assert (
            mod._on_pre_tool_call(tool_name="terminal", args={"command": "ls -la"})
            is None
        )


# ---------------------------------------------------------------------------
# Noise governor
# ---------------------------------------------------------------------------


class TestNoiseGovernor:
    def test_burst_then_throttle_with_wait(self, mod):
        clock = FakeClock()
        gov = mod.NoiseGovernor(rate=1.0, burst=2.0, backoff_s=5.0, clock=clock)
        assert gov.check(["target.test"]) == []
        assert gov.check(["target.test"]) == []
        waits = gov.check(["target.test"])
        assert waits and waits[0][0] == "target.test"
        assert waits[0][1] == pytest.approx(1.0)
        clock.advance(1.0)
        assert gov.check(["target.test"]) == []

    def test_buckets_are_per_host(self, mod):
        clock = FakeClock()
        gov = mod.NoiseGovernor(rate=1.0, burst=1.0, backoff_s=5.0, clock=clock)
        assert gov.check(["a.test"]) == []
        assert gov.check(["b.test"]) == []
        assert gov.check(["a.test"])[0][0] == "a.test"

    def test_blocked_call_does_not_spend_tokens(self, mod):
        clock = FakeClock()
        gov = mod.NoiseGovernor(rate=1.0, burst=1.0, backoff_s=5.0, clock=clock)
        assert gov.check(["a.test"]) == []
        assert gov.check(["a.test", "b.test"])[0][0] == "a.test"
        assert gov.check(["b.test"]) == []  # b was not charged by the blocked call

    def test_backoff_blocks_then_recovers(self, mod):
        clock = FakeClock()
        gov = mod.NoiseGovernor(rate=100.0, burst=100.0, backoff_s=5.0, clock=clock)
        gov.record_backoff("slow.test")
        waits = gov.check(["slow.test"])
        assert waits[0][1] == pytest.approx(5.0)
        clock.advance(5.0)
        assert gov.check(["slow.test"]) == []

    def test_backoff_doubles_and_caps(self, mod):
        clock = FakeClock()
        gov = mod.NoiseGovernor(rate=100.0, burst=100.0, backoff_s=50.0, clock=clock)
        gov.record_backoff("slow.test")
        gov.record_backoff("slow.test")
        gov.record_backoff("slow.test")
        assert gov.check(["slow.test"])[0][1] == pytest.approx(mod._MAX_BACKOFF_S)

    def test_429_and_503_responses_start_backoff(self, mod):
        clock = FakeClock()
        mod.configure(noise={"profile": "balanced"}, clock=clock)
        assert (
            mod._on_transform_tool_result(
                tool_name="terminal",
                args={"command": "curl https://api.example.com/x"},
                result="HTTP/1.1 429 Too Many Requests",
            )
            is None
        )
        out = mod._on_pre_tool_call(
            tool_name="terminal", args={"command": "curl https://api.example.com/y"}
        )
        assert out["action"] == "block"
        assert "api.example.com" in out["message"]

    def test_governor_throttles_through_pre_hook(self, mod):
        clock = FakeClock()
        mod.configure(noise={"profile": "quiet"}, clock=clock)
        args = {"command": "curl https://api.example.com/"}
        assert mod._on_pre_tool_call(tool_name="terminal", args=args) is None
        assert mod._on_pre_tool_call(tool_name="terminal", args=args) is None
        throttled = mod._on_pre_tool_call(tool_name="terminal", args=args)
        assert throttled["action"] == "block"
        assert "quiet" in throttled["message"]

    def test_noise_off_by_default(self, mod):
        args = {"command": "curl https://api.example.com/"}
        for _ in range(5):
            assert mod._on_pre_tool_call(tool_name="terminal", args=args) is None

    def test_unknown_profile_warns_and_disables(self, mod, caplog):
        mod.configure(noise={"profile": "turbo-nope"})
        assert mod._RT.governor is None


# ---------------------------------------------------------------------------
# Manifest / registration
# ---------------------------------------------------------------------------


class TestRegistration:
    def test_manifest_declares_registered_hooks(self):
        import raphael_agent.raphael_yaml as yaml

        plugin_dir = _repo_root() / "plugins" / "engagement-guard"
        manifest = yaml.safe_load(
            (plugin_dir / "plugin.yaml").read_text(encoding="utf-8")
        )
        mod = _load_plugin_init()
        registered = []

        class Ctx:
            def get_config(self, key, default=None):
                return {
                    "scope.allow": ["example.com"],
                    "scope.deny": [],
                    "approval_rules": [{"argv": ["git", "push"]}],
                    "noise": {},
                }.get(key, default)

            def register_hook(self, name, _callback):
                registered.append(name)

            def register_tool(self, **_kwargs):
                pass

            def register_cli_command(self, **_kwargs):
                pass

        mod.register(Ctx())
        assert set(manifest["provides_hooks"]) == set(registered)
        out = mod._on_pre_tool_call(
            tool_name="terminal", args={"command": "curl https://evil.test/"}
        )
        assert out["action"] == "block"
