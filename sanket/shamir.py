"""Shamir secret sharing over the prime field GF(2^521 - 1).

Used for "no log, no key": part of every document key is split between the
ledger nodes, and a recipient only gets enough shares after the ledger quorum
has committed their signed decryption record. Shamir sharing is
information-theoretically secure, so it is quantum-safe by construction.
"""
from __future__ import annotations

import secrets

PRIME = 2 ** 521 - 1
_SHARE_BYTES = 66


def split(secret: bytes, k: int, n: int) -> list[tuple[int, bytes]]:
    if not 1 <= k <= n:
        raise ValueError("need 1 <= k <= n")
    s = int.from_bytes(secret, "big")
    if s >= PRIME:
        raise ValueError("secret too large")
    coeffs = [s] + [secrets.randbelow(PRIME) for _ in range(k - 1)]
    shares = []
    for x in range(1, n + 1):
        y = 0
        for c in reversed(coeffs):
            y = (y * x + c) % PRIME
        shares.append((x, y.to_bytes(_SHARE_BYTES, "big")))
    return shares


def combine(shares: list[tuple[int, bytes]], length: int = 32) -> bytes:
    pts = [(x, int.from_bytes(y, "big")) for x, y in shares]
    if len({x for x, _ in pts}) != len(pts):
        raise ValueError("duplicate share index")
    total = 0
    for i, (xi, yi) in enumerate(pts):
        num, den = 1, 1
        for j, (xj, _) in enumerate(pts):
            if i != j:
                num = (num * -xj) % PRIME
                den = (den * (xi - xj)) % PRIME
        total = (total + yi * num * pow(den, -1, PRIME)) % PRIME
    return total.to_bytes(length, "big")
