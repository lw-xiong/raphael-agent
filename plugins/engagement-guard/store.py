"""Shared JSON store for engagement-guard with optional Fernet encryption at rest.

``configure(encrypt=True)`` turns on encryption for every store (findings, graph, traffic). Encrypted
files carry an ``EG-FERNET:v1:`` prefix and are decrypted with the key at
``<raphael home>/engagement-guard/store.key`` (generated on first encrypted write, mode 0600).
Plaintext stores stay readable when encryption is on, so toggling never loses existing data.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

from raphael_constants import get_raphael_home

_PREFIX = "EG-FERNET:v1:"
_ENABLED = False
_LOCK = threading.Lock()


def configure(*, encrypt: bool = False) -> None:
    global _ENABLED
    with _LOCK:
        _ENABLED = bool(encrypt)


def enabled() -> bool:
    return _ENABLED


def key_path() -> Path:
    return get_raphael_home() / "engagement-guard" / "store.key"


def _fernet():
    from cryptography.fernet import Fernet

    path = key_path()
    with _LOCK:
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(Fernet.generate_key())
            try:
                path.chmod(0o600)
            except OSError:
                pass
        key = path.read_bytes().strip()
    return Fernet(key)


def encrypt_text(text: str) -> str:
    if not _ENABLED:
        return text
    token = _fernet().encrypt(text.encode("utf-8")).decode("ascii")
    return _PREFIX + token


def decrypt_text(raw: str) -> str:
    if not raw.startswith(_PREFIX):
        return raw
    from cryptography.fernet import InvalidToken

    try:
        return _fernet().decrypt(raw[len(_PREFIX) :].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        raise ValueError(
            "could not decrypt engagement-guard store (wrong or missing store.key)"
        )


def load_json(path: Path, default: Any) -> Any:
    """Read a store file. Raises ``ValueError`` when an encrypted payload cannot be decrypted.

    Defaulting on a bad key would let the next ``save_json`` mint a new key and drop the old
    store, so a decrypt failure surfaces instead.
    """
    try:
        raw = path.read_text(encoding="utf-8")
    except (FileNotFoundError, OSError):
        return default
    raw = decrypt_text(raw)
    try:
        data = json.loads(raw)
    except ValueError:
        return default
    return data if data is not None else default


def save_json(path: Path, data: Any) -> None:
    text = json.dumps(data, indent=2, ensure_ascii=False)
    if _ENABLED:
        text = encrypt_text(text)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)
