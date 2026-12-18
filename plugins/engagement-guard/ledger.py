"""Evidence-bound findings ledger for the engagement-guard plugin.

Findings keep the exact evidence quote and the proof (captured response/body) that justify them.
A finding is ``verified`` only when a non-empty proof and a verbatim evidence quote support it; the
quote is checked against the decoded body too (base64 + gzip/deflate, matching ARTEX's gzip/deflate
decode before the quote check). Retests record ``Still reproducible`` / ``Fixed`` / ``Cannot confirm``
without discarding the original evidence.

State lives at ``<raphael home>/engagement-guard/findings.json`` (atomic replace, process lock).
"""

from __future__ import annotations

import base64
import gzip
import json
import os
import threading
import time
import zlib
from typing import Any, Optional

from raphael_constants import get_raphael_home

from . import store

RETEST_RESULTS = ("Still reproducible", "Fixed", "Cannot confirm")
_LOCK = threading.Lock()


def _path():
    return get_raphael_home() / "engagement-guard" / "findings.json"


def _load() -> dict[str, Any]:
    data = store.load_json(_path(), None)
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        return {"next_id": 1, "findings": []}
    data.setdefault("next_id", len(data["findings"]) + 1)
    return data


def _save(data: dict[str, Any]) -> None:
    store.save_json(_path(), data)


def _decode_body(proof: str) -> str:
    """Proof text, or the decoded body when *proof* is a base64 gzip/deflate/plain blob."""
    raw = proof.strip()
    try:
        blob = base64.b64decode(raw, validate=True)
    except (ValueError, TypeError):
        return proof
    for decode in (gzip.decompress, zlib.decompress, lambda b: b):
        try:
            return decode(blob).decode("utf-8", errors="replace")
        except Exception:
            continue
    return proof


def proof_supports(quote: Any, proof: Any) -> bool:
    """True when *quote* appears verbatim in *proof* (raw or base64 gzip/deflate decoded)."""
    if (
        not isinstance(quote, str)
        or not quote
        or not isinstance(proof, str)
        or not proof
    ):
        return False
    return quote in proof or quote in _decode_body(proof)


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def record_finding(
    title: str,
    target: str,
    summary: str,
    evidence: str,
    *,
    proof: str = "",
    severity: str = "info",
    cwe: str = "",
) -> dict[str, Any]:
    if not (
        isinstance(title, str)
        and title.strip()
        and isinstance(target, str)
        and target.strip()
        and isinstance(evidence, str)
        and evidence.strip()
    ):
        raise ValueError("title, target and evidence are required")
    verified = proof_supports(evidence, proof)
    with _LOCK:
        data = _load()
        fid = int(data.get("next_id", 1))
        data["next_id"] = fid + 1
        finding = {
            "id": f"F-{fid}",
            "title": title.strip(),
            "target": target.strip(),
            "summary": summary if isinstance(summary, str) else "",
            "severity": severity if isinstance(severity, str) and severity else "info",
            "cwe": cwe if isinstance(cwe, str) else "",
            "evidence": evidence,
            "proof": proof if isinstance(proof, str) else "",
            "proof_strength": "proof-bound" if verified else "unverified-claim",
            "verified": verified,
            "status": "open",
            "retest": None,
            "created_at": _now_iso(),
            "updated_at": _now_iso(),
        }
        data["findings"].append(finding)
        _save(data)
        return finding


def _find(data: dict[str, Any], finding_id: Any) -> Optional[dict[str, Any]]:
    key = str(finding_id).strip()
    for finding in data["findings"]:
        if finding.get("id") == key:
            return finding
    return None


def verify_finding(finding_id: str, proof: str, quote: str) -> dict[str, Any]:
    with _LOCK:
        data = _load()
        finding = _find(data, finding_id)
        if finding is None:
            raise ValueError(f"unknown finding {finding_id!r}")
        supported = proof_supports(quote, proof)
        if supported:
            finding["proof"] = proof
            finding["evidence"] = quote
            finding["verified"] = True
            finding["proof_strength"] = "proof-bound"
        finding["updated_at"] = _now_iso()
        _save(data)
        return {"supported": supported, "finding": finding}


def retest_finding(
    finding_id: str, result: str, note: str = "", fixed_version: str = ""
) -> dict[str, Any]:
    if result not in RETEST_RESULTS:
        raise ValueError(f"result must be one of {RETEST_RESULTS}")
    with _LOCK:
        data = _load()
        finding = _find(data, finding_id)
        if finding is None:
            raise ValueError(f"unknown finding {finding_id!r}")
        finding["retest"] = {
            "result": result,
            "note": note if isinstance(note, str) else "",
            "fixed_version": fixed_version if isinstance(fixed_version, str) else "",
            "at": _now_iso(),
        }
        finding["status"] = "fixed" if result == "Fixed" else "open"
        finding["updated_at"] = _now_iso()
        _save(data)
        return finding


def list_findings(status: str = "all") -> list[dict[str, Any]]:
    with _LOCK:
        findings = _load()["findings"]
    if status and status != "all":
        findings = [
            f
            for f in findings
            if f.get("status") == status or (status == "verified" and f.get("verified"))
        ]
    return findings


def report_markdown() -> str:
    findings = list_findings()
    if not findings:
        return "# Engagement findings report\n\nNo findings recorded.\n"
    lines = [
        "# Engagement findings report",
        "",
        "| ID | Title | Target | Severity | Status | Proof | Retest |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for f in findings:
        retest = (f.get("retest") or {}).get("result", "—")
        cells = [
            f["id"],
            f["title"],
            f["target"],
            f["severity"],
            f["status"],
            f.get("proof_strength", "—"),
            retest,
        ]
        lines.append(
            "| "
            + " | ".join(str(c).replace("|", "\\|").replace("\n", " ") for c in cells)
            + " |"
        )
    lines.append("")
    for f in findings:
        lines += [
            f"## {f['id']} — {f['title']}",
            "",
            f"- Target: `{f['target']}`",
            f"- Evidence quote: `{f['evidence']}`",
        ]
        if f.get("proof"):
            lines.append(f"- Proof (first 200 chars): `{f['proof'][:200]}`")
        if f.get("summary"):
            lines.append(f"- Summary: {f['summary']}")
        lines.append("")
    return "\n".join(lines)
