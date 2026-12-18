"""Tiny JSON-over-HTTP helpers (standard library only, local network only)."""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from ..util import SanketError


def post(url: str, body: dict, timeout: float = 10.0) -> dict:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    return _do(req, timeout)


def get(url: str, timeout: float = 10.0) -> dict:
    return _do(urllib.request.Request(url, method="GET"), timeout)


def _do(req, timeout):
    # Explicitly bypass any system proxy: ledger traffic must stay on the local network.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        try:
            msg = json.loads(exc.read()).get("error", str(exc))
        except Exception:
            msg = str(exc)
        raise SanketError(msg) from exc
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
        raise SanketError(f"cannot reach {req.full_url}: {exc}") from exc
