"""Asset-graph, coverage, traffic tools and CLI command for engagement-guard."""

from __future__ import annotations

import argparse
import json
import time
from typing import Any, Callable

from . import graph, traffic


def _out(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False)


# --- handlers -----------------------------------------------------------------


def _handle_asset_observe(args: dict[str, Any], **_: Any) -> str:
    port = args.get("port")
    try:
        port = int(port) if port not in (None, "") else None
        result = graph.observe_asset(
            str(args.get("kind", "")),
            str(args.get("value", "")),
            port=port,
            source=str(args.get("source", "")),
        )
    except (ValueError, TypeError) as err:
        return _out({"success": False, "error": str(err)})
    return _out({"success": True, **result})


def _handle_asset_list(args: dict[str, Any], **_: Any) -> str:
    assets = graph.list_assets(str(args.get("kind", "")), str(args.get("query", "")))
    return _out({"success": True, "assets": assets})


def _handle_asset_anchor(args: dict[str, Any], **_: Any) -> str:
    try:
        asset = graph.anchor_asset(
            str(args.get("asset_id", "")),
            str(args.get("ref_kind", "")),
            str(args.get("ref_id", "")),
            str(args.get("label", "")),
        )
    except ValueError as err:
        return _out({"success": False, "error": str(err)})
    return _out({"success": True, "asset": asset})


def _handle_intent_add(args: dict[str, Any], **_: Any) -> str:
    try:
        intent = graph.add_intent(
            str(args.get("description", "")), args.get("asset_ids") or []
        )
    except (ValueError, TypeError) as err:
        return _out({"success": False, "error": str(err)})
    return _out({"success": True, "intent": intent})


def _handle_fact_add(args: dict[str, Any], **_: Any) -> str:
    try:
        fact = graph.add_fact(
            str(args.get("text", "")),
            intent_id=str(args.get("intent_id", "")),
            asset_ids=args.get("asset_ids") or [],
        )
    except (ValueError, TypeError) as err:
        return _out({"success": False, "error": str(err)})
    return _out({"success": True, "fact": fact})


def _handle_asset_import(args: dict[str, Any], **_: Any) -> str:
    payload = args.get("payload")
    if payload is None:
        payload = args.get("items")
    result = graph.import_assets(payload)
    return _out({"success": not result["errors"], **result})


def _handle_coverage_report(args: dict[str, Any], **_: Any) -> str:
    if args.get("format", "markdown") == "json":
        return _out({"success": True, **graph.coverage()})
    return graph.coverage_markdown()


def _handle_traffic_record(args: dict[str, Any], **_: Any) -> str:
    try:
        exchange = traffic.record_exchange(
            str(args.get("method", "GET")),
            str(args.get("url", "")),
            request_headers=args.get("request_headers") or {},
            request_body=args.get("request_body", ""),
            status=args.get("status", 0),
            response_headers=args.get("response_headers") or {},
            response_body=args.get("response_body", ""),
            note=str(args.get("note", "")),
        )
    except (ValueError, TypeError) as err:
        return _out({"success": False, "error": str(err)})
    return _out({"success": True, "exchange": exchange})


def _handle_traffic_list(args: dict[str, Any], **_: Any) -> str:
    limit = args.get("limit", 50)
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 50
    return _out(
        {
            "success": True,
            "exchanges": traffic.list_exchanges(str(args.get("host", "")), limit),
        }
    )


def _handle_traffic_import_har(args: dict[str, Any], **_: Any) -> str:
    try:
        created = traffic.import_har(args.get("har"))
    except ValueError as err:
        return _out({"success": False, "error": str(err)})
    return _out(
        {"success": True, "imported": len(created), "ids": [e["id"] for e in created]}
    )


def _handle_traffic_export_har(args: dict[str, Any], **_: Any) -> str:
    return _out({"success": True, "har": traffic.export_har()})


def _handle_traffic_replay(args: dict[str, Any], **_: Any) -> str:
    try:
        timeout = float(args.get("timeout_s", 30))
        replay = traffic.replay_exchange(
            str(args.get("exchange_id", "")),
            timeout=timeout,
            method=args.get("method"),
            url=args.get("url"),
            request_headers=args.get("request_headers"),
            request_body=args.get("request_body"),
        )
    except (ValueError, TypeError) as err:
        return _out({"success": False, "error": str(err)})
    return _out({"success": True, "exchange": replay})


# --- schemas ------------------------------------------------------------------

_ASSET_OBSERVE_SCHEMA = {
    "type": "object",
    "properties": {
        "kind": {
            "type": "string",
            "enum": ["root_domain", "subdomain", "ip", "service", "app", "endpoint"],
            "description": "Asset kind.",
        },
        "value": {
            "type": "string",
            "description": "Host, IP, host:port, or http(s) URL.",
        },
        "port": {
            "type": "integer",
            "description": "Optional port for a service asset.",
        },
        "source": {"type": "string", "description": "Where the asset came from."},
    },
    "required": ["kind", "value"],
}

_ASSET_LIST_SCHEMA = {
    "type": "object",
    "properties": {
        "kind": {"type": "string", "description": "Optional asset kind filter."},
        "query": {
            "type": "string",
            "description": "Optional substring filter on key or id.",
        },
    },
}

_ASSET_ANCHOR_SCHEMA = {
    "type": "object",
    "properties": {
        "asset_id": {"type": "string", "description": "Asset id such as A-1."},
        "ref_kind": {"type": "string", "enum": ["intent", "fact", "finding"]},
        "ref_id": {
            "type": "string",
            "description": "Referenced node id (intent, fact or finding id).",
        },
        "label": {"type": "string", "description": "Optional anchor label."},
    },
    "required": ["asset_id", "ref_kind", "ref_id"],
}

_INTENT_ADD_SCHEMA = {
    "type": "object",
    "properties": {
        "description": {
            "type": "string",
            "description": "The tested direction or intent.",
        },
        "asset_ids": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Assets this intent touches.",
        },
    },
    "required": ["description"],
}

_FACT_ADD_SCHEMA = {
    "type": "object",
    "properties": {
        "text": {"type": "string", "description": "Observed fact."},
        "intent_id": {
            "type": "string",
            "description": "Optional intent this fact derives from.",
        },
        "asset_ids": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Assets this fact touches.",
        },
    },
    "required": ["text"],
}

_ASSET_IMPORT_SCHEMA = {
    "type": "object",
    "properties": {
        "payload": {
            "description": "CSV/plain lines (kind,value[,port]), a list of {kind,value,port} items, JSON text, or a ScopeSentry-style object of kind lists (domains, subdomains, ips, services, sites, endpoints).",
        },
    },
    "required": ["payload"],
}

_COVERAGE_SCHEMA = {
    "type": "object",
    "properties": {"format": {"type": "string", "enum": ["markdown", "json"]}},
}

_TRAFFIC_RECORD_SCHEMA = {
    "type": "object",
    "properties": {
        "method": {"type": "string", "description": "HTTP method."},
        "url": {"type": "string", "description": "Absolute request URL."},
        "request_headers": {"type": "object", "description": "Request headers."},
        "request_body": {
            "type": "string",
            "description": "Request body (clipped to 256 KiB).",
        },
        "status": {"type": "integer", "description": "Response status code."},
        "response_headers": {"type": "object", "description": "Response headers."},
        "response_body": {
            "type": "string",
            "description": "Response body (clipped to 256 KiB).",
        },
        "note": {"type": "string", "description": "Optional note."},
    },
    "required": ["url"],
}

_TRAFFIC_LIST_SCHEMA = {
    "type": "object",
    "properties": {
        "host": {"type": "string", "description": "Optional exact host filter."},
        "limit": {"type": "integer", "description": "Maximum rows (default 50)."},
    },
}

_TRAFFIC_IMPORT_HAR_SCHEMA = {
    "type": "object",
    "properties": {
        "har": {"type": "string", "description": "HAR 1.2 JSON text to import."}
    },
    "required": ["har"],
}

_TRAFFIC_EXPORT_HAR_SCHEMA = {
    "type": "object",
    "properties": {},
}

_TRAFFIC_REPLAY_SCHEMA = {
    "type": "object",
    "properties": {
        "exchange_id": {
            "type": "string",
            "description": "Stored exchange id such as T-1.",
        },
        "timeout_s": {
            "type": "number",
            "description": "Request timeout in seconds (default 30).",
        },
        "method": {
            "type": "string",
            "description": "Override the recorded method, e.g. POST.",
        },
        "url": {
            "type": "string",
            "description": "Override the recorded absolute URL.",
        },
        "request_headers": {
            "type": "object",
            "description": "Headers merged over the recorded ones (auth token, content type, ...).",
        },
        "request_body": {
            "description": "Replace the recorded request body (tamper and resend).",
        },
    },
    "required": ["exchange_id"],
}


def tools() -> tuple[tuple[str, str, dict[str, Any], Callable], ...]:
    return (
        (
            "asset_observe",
            "Record one asset observation (root_domain, subdomain, ip, service, app, endpoint); deduped and linked to derived ancestors.",
            _ASSET_OBSERVE_SCHEMA,
            _handle_asset_observe,
        ),
        (
            "asset_list",
            "List observed assets, optionally filtered by kind or text.",
            _ASSET_LIST_SCHEMA,
            _handle_asset_list,
        ),
        (
            "asset_import",
            "Bulk-import assets from CSV, JSON or a ScopeSentry-style object (merged into the asset graph with dedupe).",
            _ASSET_IMPORT_SCHEMA,
            _handle_asset_import,
        ),
        (
            "asset_anchor",
            "Anchor an intent, fact or finding to an asset; an anchored asset counts as tested in coverage.",
            _ASSET_ANCHOR_SCHEMA,
            _handle_asset_anchor,
        ),
        (
            "intent_add",
            "Record an intent node anchored to assets.",
            _INTENT_ADD_SCHEMA,
            _handle_intent_add,
        ),
        (
            "fact_add",
            "Record a fact node, optionally derived from an intent and anchored to assets.",
            _FACT_ADD_SCHEMA,
            _handle_fact_add,
        ),
        (
            "coverage_report",
            "Render asset test coverage (tested = anchored) as markdown or JSON.",
            _COVERAGE_SCHEMA,
            _handle_coverage_report,
        ),
        (
            "traffic_record",
            "Store one captured HTTP request/response exchange (bodies clipped to 256 KiB).",
            _TRAFFIC_RECORD_SCHEMA,
            _handle_traffic_record,
        ),
        (
            "traffic_list",
            "List recorded exchanges, optionally by exact host.",
            _TRAFFIC_LIST_SCHEMA,
            _handle_traffic_list,
        ),
        (
            "traffic_import_har",
            "Import exchanges from a browser HAR 1.2 file.",
            _TRAFFIC_IMPORT_HAR_SCHEMA,
            _handle_traffic_import_har,
        ),
        (
            "traffic_export_har",
            "Export recorded exchanges as a HAR 1.2 document.",
            _TRAFFIC_EXPORT_HAR_SCHEMA,
            _handle_traffic_export_har,
        ),
        (
            "traffic_replay",
            "Re-issue a recorded exchange (method, URL, headers, stored body) and record the new response.",
            _TRAFFIC_REPLAY_SCHEMA,
            _handle_traffic_replay,
        ),
    )


# --- CLI ----------------------------------------------------------------------


def setup_cli(subparser: argparse.ArgumentParser) -> None:
    subs = subparser.add_subparsers(dest="eg_cmd", required=True)
    proxy = subs.add_parser(
        "proxy", help="run the recording proxy (HTTP + TLS capture)"
    )
    proxy.add_argument("--host", default="127.0.0.1")
    proxy.add_argument("--port", type=int, default=8788)
    subs.add_parser("coverage", help="print asset coverage")
    subs.add_parser("report", help="print the findings report")
    tr = subs.add_parser("traffic", help="list or replay recorded exchanges")
    tr.add_argument(
        "action",
        nargs="?",
        choices=["list", "replay", "import", "export"],
        default="list",
    )
    tr.add_argument("exchange_id", nargs="?")
    tr.add_argument("--host", default="")
    tr.add_argument("--limit", type=int, default=50)
    tr.add_argument("--method", default=None)
    tr.add_argument("--url", default=None)
    tr.add_argument("--header", action="append", default=[], metavar="KEY=VALUE")
    tr.add_argument("--body", default=None)


def cli_handler(args: argparse.Namespace) -> int:
    cmd = getattr(args, "eg_cmd", "coverage")
    if cmd == "proxy":
        proxy = traffic.RecordingProxy(host=args.host, port=args.port)
        proxy.start()
        print(f"engagement-guard recording proxy on {proxy.url} (Ctrl+C to stop)")
        try:
            while proxy._thread is not None and proxy._thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            proxy.stop()
        return 0
    if cmd == "coverage":
        print(graph.coverage_markdown(), end="")
        return 0
    if cmd == "report":
        from . import ledger

        print(ledger.report_markdown(), end="")
        return 0
    if cmd == "traffic":
        if args.action == "import":
            if not args.exchange_id:
                print("usage: engagement-guard traffic import FILE")
                return 2
            from pathlib import Path

            created = traffic.import_har(
                Path(args.exchange_id).read_text(encoding="utf-8")
            )
            print(
                json.dumps(
                    {
                        "success": True,
                        "imported": len(created),
                        "ids": [e["id"] for e in created],
                    }
                )
            )
            return 0
        if args.action == "export":
            print(
                json.dumps(
                    {"success": True, "har": traffic.export_har()}, ensure_ascii=False
                )
            )
            return 0
        if args.action == "replay":
            if not args.exchange_id:
                print("usage: engagement-guard traffic replay EXCHANGE_ID")
                return 2
            headers = {}
            for raw in getattr(args, "header", None) or []:
                key, _, value = str(raw).partition("=")
                if key:
                    headers[key] = value
            try:
                exchange = traffic.replay_exchange(
                    args.exchange_id,
                    method=getattr(args, "method", None),
                    url=getattr(args, "url", None),
                    request_headers=headers or None,
                    request_body=getattr(args, "body", None),
                )
            except ValueError as err:
                print(json.dumps({"success": False, "error": str(err)}))
                return 2
            print(
                json.dumps({"success": True, "exchange": exchange}, ensure_ascii=False)
            )
            return 0
        print(
            json.dumps(
                {
                    "success": True,
                    "exchanges": traffic.list_exchanges(args.host, args.limit),
                }
            )
        )
        return 0
    return 2
