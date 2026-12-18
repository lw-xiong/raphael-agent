"""Asset graph + coverage ledger for the engagement-guard plugin.

Compact port of ARTEX's shared asset graph and coverage ledger: assets of kind ``root_domain``,
``subdomain``, ``ip``, ``service``, ``app`` and ``endpoint`` are deduplicated by the program, parent
chains are derived automatically, and intents/facts/findings anchor to assets so every asset knows
whether it was tested and every direction knows which assets it touched.

State lives at ``<raphael home>/engagement-guard/graph.json`` (atomic replace, process lock).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
import time
from typing import Any, Optional
from urllib.parse import urlparse

from raphael_constants import get_raphael_home

from . import store

KINDS = ("root_domain", "subdomain", "ip", "service", "app", "endpoint")
ANCHOR_KINDS = ("intent", "fact", "finding")
_LOCK = threading.Lock()
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$"
)


def _path():
    return get_raphael_home() / "engagement-guard" / "graph.json"


def _load() -> dict[str, Any]:
    data = store.load_json(_path(), None)
    if not isinstance(data, dict) or not isinstance(data.get("assets"), list):
        data = {
            "assets": [],
            "intents": [],
            "facts": [],
            "counters": {"asset": 1, "intent": 1, "fact": 1},
        }
    data.setdefault("assets", [])
    data.setdefault("intents", [])
    data.setdefault("facts", [])
    data.setdefault("counters", {"asset": 1, "intent": 1, "fact": 1})
    return data


def _save(data: dict[str, Any]) -> None:
    store.save_json(_path(), data)


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _host_chain(host: str) -> list[tuple[str, str]]:
    """Ordered (kind, value) chain for a host: root_domain first, then subdomain/ip."""
    host = host.strip().strip("[]").lower().rstrip(".")
    if _is_ip(host):
        return [("ip", host)]
    if not _HOST_RE.match(host):
        return []
    labels = host.split(".")
    if len(labels) == 2:
        return [("root_domain", host)]
    root = ".".join(labels[-2:])
    return [("root_domain", root), ("subdomain", host)]


def normalize_asset(
    kind: str, value: str, port: Optional[int] = None
) -> tuple[Optional[str], Optional[str]]:
    """Return (normalized key, derived host) or (None, None) when malformed."""
    if kind not in KINDS or not isinstance(value, str) or not value.strip():
        return None, None
    raw = value.strip()
    host = ""
    if kind in ("endpoint", "app"):
        parsed = urlparse(raw)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None, None
        host = parsed.hostname.lower().strip("[]").rstrip(".")
        path = parsed.path or "/"
        if kind == "endpoint":
            netloc = host + (f":{parsed.port}" if parsed.port else "")
            return f"{parsed.scheme}://{netloc}{path}", host
        return f"{parsed.scheme}://{host}", host
    if kind == "service":
        parsed = urlparse("//" + raw)
        if not parsed.hostname:
            return None, None
        host = parsed.hostname.lower().strip("[]").rstrip(".")
        p = port if port is not None else parsed.port
        if not p or not (0 < int(p) < 65536):
            return None, None
        return f"{host}:{int(p)}", host
    host = raw.lower().strip("[]").rstrip(".")
    if kind == "ip":
        if not _is_ip(host):
            return None, None
        return str(ipaddress.ip_address(host)), host
    if kind == "root_domain":
        chain = _host_chain(host)
        return (host, host) if chain else (None, None)
    if kind == "subdomain":
        chain = _host_chain(host)
        return (
            (host, host)
            if len(chain) == 2 and chain[-1][0] == "subdomain"
            else (None, None)
        )
    return None, None


def _existing(data: dict[str, Any], kind: str, key: str) -> Optional[dict[str, Any]]:
    for asset in data["assets"]:
        if asset.get("kind") == kind and asset.get("key") == key:
            return asset
    return None


def _ensure(
    data: dict[str, Any], kind: str, key: str, source: str = ""
) -> tuple[dict[str, Any], bool]:
    found = _existing(data, kind, key)
    if found is not None:
        return found, False
    aid = f"A-{int(data['counters']['asset'])}"
    data["counters"]["asset"] = int(data["counters"]["asset"]) + 1
    asset = {
        "id": aid,
        "kind": kind,
        "key": key,
        "source": source,
        "first_seen": _now_iso(),
        "parents": [],
        "children": [],
        "anchors": [],
    }
    data["assets"].append(asset)
    return asset, True


def _link(data: dict[str, Any], parent: dict[str, Any], child: dict[str, Any]) -> None:
    if parent["id"] == child["id"]:
        return
    if parent["id"] not in child["parents"]:
        child["parents"].append(parent["id"])
    if child["id"] not in parent["children"]:
        parent["children"].append(child["id"])


def observe_asset(
    kind: str, value: str, *, port: Optional[int] = None, source: str = ""
) -> dict[str, Any]:
    """Deduplicating observe: creates the asset plus its derived ancestors and parent links."""
    key, host = normalize_asset(kind, value, port)
    if key is None:
        raise ValueError(f"invalid {kind!r} asset value {value!r}")
    with _LOCK:
        data = _load()
        asset, created = _ensure(data, kind, key, source)
        parent = None
        for pkind, pvalue in _host_chain(host):
            ancestor, _ = _ensure(data, pkind, pvalue, "derived")
            if parent is not None:
                _link(data, parent, ancestor)
            parent = ancestor
        if kind == "service":
            # service host:port is a child of the host asset (ip or lowest host asset)
            if parent is not None:
                _link(data, parent, asset)
        elif kind in ("endpoint", "app"):
            if parent is not None:
                _link(data, parent, asset)
            parsed = urlparse(asset["key"])
            if parsed.port:
                service, _ = _ensure(
                    data, "service", f"{parsed.hostname}:{parsed.port}", "derived"
                )
                if parent is not None:
                    _link(data, parent, service)
                _link(data, service, asset)
        elif kind == "subdomain" and parent is not None:
            _link(data, parent, asset)
        _save(data)
        return {"asset": asset, "created": created}


def anchor_asset(
    asset_id: str, ref_kind: str, ref_id: str, label: str = ""
) -> dict[str, Any]:
    if ref_kind not in ANCHOR_KINDS:
        raise ValueError(f"ref_kind must be one of {ANCHOR_KINDS}")
    if not isinstance(ref_id, str) or not ref_id.strip():
        raise ValueError("ref_id is required")
    with _LOCK:
        data = _load()
        asset = next((a for a in data["assets"] if a.get("id") == asset_id), None)
        if asset is None:
            raise ValueError(f"unknown asset {asset_id!r}")
        anchor = {
            "kind": ref_kind,
            "ref_id": ref_id.strip(),
            "label": label if isinstance(label, str) else "",
            "at": _now_iso(),
        }
        if not any(
            a["kind"] == anchor["kind"] and a["ref_id"] == anchor["ref_id"]
            for a in asset["anchors"]
        ):
            asset["anchors"].append(anchor)
        _save(data)
        return asset


def list_assets(kind: str = "", query: str = "") -> list[dict[str, Any]]:
    with _LOCK:
        assets = _load()["assets"]
    if kind:
        assets = [a for a in assets if a.get("kind") == kind]
    if query:
        needle = query.lower()
        assets = [
            a
            for a in assets
            if needle in a.get("key", "").lower() or needle in a.get("id", "").lower()
        ]
    return assets


def add_intent(
    description: str, asset_ids: Optional[list[str]] = None
) -> dict[str, Any]:
    if not isinstance(description, str) or not description.strip():
        raise ValueError("description is required")
    with _LOCK:
        data = _load()
        ids = [str(a) for a in (asset_ids or [])]
        known = {a["id"] for a in data["assets"]}
        missing = [a for a in ids if a not in known]
        if missing:
            raise ValueError(f"unknown asset ids: {missing}")
        iid = f"I-{int(data['counters']['intent'])}"
        data["counters"]["intent"] = int(data["counters"]["intent"]) + 1
        intent = {
            "id": iid,
            "description": description.strip(),
            "asset_ids": ids,
            "status": "in_progress",
            "created_at": _now_iso(),
        }
        data["intents"].append(intent)
        for asset in data["assets"]:
            if asset["id"] in ids and not any(
                a["kind"] == "intent" and a["ref_id"] == iid for a in asset["anchors"]
            ):
                asset["anchors"].append(
                    {
                        "kind": "intent",
                        "ref_id": iid,
                        "label": description.strip(),
                        "at": _now_iso(),
                    }
                )
        _save(data)
        return intent


def add_fact(
    text: str, *, intent_id: str = "", asset_ids: Optional[list[str]] = None
) -> dict[str, Any]:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("text is required")
    with _LOCK:
        data = _load()
        if intent_id and not any(i["id"] == intent_id for i in data["intents"]):
            raise ValueError(f"unknown intent {intent_id!r}")
        ids = [str(a) for a in (asset_ids or [])]
        known = {a["id"] for a in data["assets"]}
        missing = [a for a in ids if a not in known]
        if missing:
            raise ValueError(f"unknown asset ids: {missing}")
        fid = f"FA-{int(data['counters']['fact'])}"
        data["counters"]["fact"] = int(data["counters"]["fact"]) + 1
        fact = {
            "id": fid,
            "text": text.strip(),
            "intent_id": intent_id,
            "asset_ids": ids,
            "created_at": _now_iso(),
        }
        data["facts"].append(fact)
        for asset in data["assets"]:
            if asset["id"] in ids and not any(
                a["kind"] == "fact" and a["ref_id"] == fid for a in asset["anchors"]
            ):
                asset["anchors"].append(
                    {
                        "kind": "fact",
                        "ref_id": fid,
                        "label": text.strip(),
                        "at": _now_iso(),
                    }
                )
        _save(data)
        return fact


def coverage() -> dict[str, Any]:
    """Per-kind tested/untested counts and the list of untested asset ids (tested = anchored)."""
    with _LOCK:
        assets = _load()["assets"]
    by_kind: dict[str, dict[str, int]] = {}
    untested: list[str] = []
    for asset in assets:
        bucket = by_kind.setdefault(
            asset["kind"], {"total": 0, "tested": 0, "untested": 0}
        )
        bucket["total"] += 1
        if asset.get("anchors"):
            bucket["tested"] += 1
        else:
            bucket["untested"] += 1
            untested.append(asset["id"])
    return {
        "by_kind": by_kind,
        "tested": len(assets) - len(untested),
        "untested": untested,
        "total": len(assets),
    }


def coverage_markdown() -> str:
    report = coverage()
    lines = ["# Asset coverage", ""]
    if not report["total"]:
        return "\n".join(lines + ["No assets observed.", ""])
    lines += ["| Kind | Total | Tested | Untested |", "| --- | --- | --- | --- |"]
    for kind in sorted(report["by_kind"]):
        b = report["by_kind"][kind]
        lines.append(f"| {kind} | {b['total']} | {b['tested']} | {b['untested']} |")
    lines += ["", f"Tested {report['tested']} of {report['total']}."]
    if report["untested"]:
        lines.append("Untested: " + ", ".join(report["untested"]))
    return "\n".join(lines) + "\n"


_KIND_ALIASES = {
    "root_domain": "root_domain",
    "root_domains": "root_domain",
    "domain": "root_domain",
    "domains": "root_domain",
    "subdomain": "subdomain",
    "subdomains": "subdomain",
    "ip": "ip",
    "ips": "ip",
    "service": "service",
    "services": "service",
    "app": "app",
    "apps": "app",
    "site": "app",
    "sites": "app",
    "endpoint": "endpoint",
    "endpoints": "endpoint",
}


def _import_items(payload: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []

    def add_line(line: str) -> None:
        parts = [part.strip() for part in line.split(",")]
        if not parts or not parts[0]:
            return
        if len(parts) == 1:
            value = parts[0]
            kind = "endpoint" if "://" in value else "root_domain"
            items.append({"kind": kind, "value": value})
            return
        port = parts[2] if len(parts) > 2 and parts[2] else None
        items.append({"kind": parts[0], "value": parts[1], "port": port})

    if isinstance(payload, str):
        text = payload.strip()
        if text.startswith("{") or text.startswith("["):
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
            if parsed is not None:
                return _import_items(parsed)
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                add_line(line)
    elif isinstance(payload, list):
        for entry in payload:
            if isinstance(entry, dict):
                items.append(entry)
            elif isinstance(entry, str):
                add_line(entry)
    elif isinstance(payload, dict):
        for key, values in payload.items():
            kind = _KIND_ALIASES.get(str(key).lower())
            if not kind or not isinstance(values, list):
                continue
            for val in values:
                if isinstance(val, dict):
                    value = (
                        val.get("value")
                        or val.get("url")
                        or val.get("host")
                        or val.get("ip")
                        or val.get("domain")
                        or val.get("name")
                    )
                    items.append(
                        {"kind": kind, "value": value, "port": val.get("port")}
                    )
                else:
                    items.append({"kind": kind, "value": val})
    return items


def import_assets(payload: Any) -> dict[str, Any]:
    """Import assets from list items, CSV/plain lines, or a ScopeSentry-style dict of kind lists."""
    result: dict[str, Any] = {"created": [], "existing": [], "errors": []}
    for item in _import_items(payload):
        kind = _KIND_ALIASES.get(str(item.get("kind", "")).strip().lower())
        value = item.get("value")
        if not kind or not isinstance(value, str) or not value.strip():
            result["errors"].append(
                {"item": item, "error": "unknown kind or missing value"}
            )
            continue
        port = item.get("port")
        try:
            port_int = int(port) if port not in (None, "") else None
            observed = observe_asset(kind, value, port=port_int, source="import")
        except (ValueError, TypeError) as exc:
            result["errors"].append({"item": item, "error": str(exc)})
            continue
        entry = {
            "id": observed["asset"]["id"],
            "kind": observed["asset"]["kind"],
            "key": observed["asset"]["key"],
        }
        (result["created"] if observed["created"] else result["existing"]).append(entry)
    return result
