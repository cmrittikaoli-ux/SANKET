"""Small shared helpers: canonical JSON, base64, hashing, file IO."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any


def canon(obj: Any) -> bytes:
    """Canonical JSON encoding used for everything that gets hashed or signed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode())


def sha3(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def sha3_hex(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def obj_hash(obj: Any) -> str:
    """SHA3-256 of the canonical JSON form, hex encoded."""
    return sha3_hex(canon(obj))


def rand_hex(nbytes: int = 16) -> str:
    return secrets.token_hex(nbytes)


def now() -> float:
    return time.time()


def iso(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def read_json(path: str | os.PathLike) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path: str | os.PathLike, obj: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
    os.replace(tmp, p)


class SanketError(Exception):
    """Any protocol, validation or verification failure."""
