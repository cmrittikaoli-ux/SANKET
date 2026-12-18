"""Independent ledger audit: re-verify every node's copy and compare them.

Catches: edited blocks (hash mismatch), forged blocks (QC signatures fail),
rule-breaking entries (replay fails), deleted/rewritten history (copies diverge).
"""
from __future__ import annotations

from collections import Counter

from ..util import SanketError
from .chain import ChainState, replay
from .client import LedgerClient


def audit(network: dict, ca_public: dict) -> dict:
    client = LedgerClient(network)
    report = {"nodes": {}, "consensus": None, "problems": []}
    chains: dict[str, list[str]] = {}
    for nid in client.urls:
        entry = {"reachable": False}
        try:
            raw = client.raw_chain(nid)
            entry["reachable"] = True
            entry["height"] = len(raw) - 1
            try:
                state: ChainState = replay(network, ca_public, raw)
                entry["verified"] = True
                chains[nid] = [b["hash"] for b in state.blocks]
            except SanketError as exc:
                entry["verified"] = False
                entry["error"] = str(exc)
                report["problems"].append(f"{nid}: {exc}")
                chains[nid] = [b.get("hash") for b in raw]
        except SanketError as exc:
            entry["error"] = str(exc)
            report["problems"].append(f"{nid}: unreachable")
        report["nodes"][nid] = entry

    verified = {n: c for n, c in chains.items() if report["nodes"][n].get("verified")}
    if verified:
        # longest verified chain agreed on by a quorum is the reference
        tips = Counter(c[-1] for c in verified.values())
        ref = max(verified.values(), key=len)
        for nid, c in chains.items():
            n = min(len(c), len(ref))
            if c[:n] != ref[:n]:
                first = next(i for i in range(n) if c[i] != ref[i])
                report["nodes"][nid]["diverges_at"] = first
                report["problems"].append(f"{nid}: copy differs from the verified majority at block {first}")
            elif len(c) < len(ref) and report["nodes"][nid].get("verified"):
                report["nodes"][nid]["behind_by"] = len(ref) - len(c)
                report["problems"].append(f"{nid}: missing {len(ref) - len(c)} block(s) that the verified majority "
                                          "holds (deleted, or not yet synced)")
        report["consensus"] = {"height": len(ref) - 1, "tip_hash": ref[-1],
                               "agreeing_nodes": [n for n, c in verified.items() if c[-1] == ref[-1]],
                               "distinct_verified_tips": len(tips)}
    report["ok"] = not report["problems"]
    return report
