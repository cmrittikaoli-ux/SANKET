"""Fingerprint of the viewer code, checked by ledger nodes before they release a key.

Prototype: the viewer reports this hash itself (a patched viewer could lie).
Production design: the hash comes from a TPM-measured, code-signed viewer
(remote attestation), so a modified viewer cannot obtain keys.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

PKG = Path(__file__).resolve().parent
VIEWER_FILES = ["viewer/app.py", "viewer/winguard.py", "watermark.py", "render.py", "session.py"]


def viewer_fingerprint() -> str:
    h = hashlib.sha256()
    for rel in VIEWER_FILES:
        data = (PKG / rel).read_bytes().replace(b"\r\n", b"\n")   # same hash on Windows and Linux checkouts
        h.update(rel.encode() + b"\0" + hashlib.sha256(data).digest())
    return h.hexdigest()
