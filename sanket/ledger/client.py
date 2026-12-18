"""Client side of the ledger protocol (used by the viewer, the sender and the forensic lab)."""
from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from .. import pqc
from ..util import SanketError, obj_hash
from . import net
from .chain import block_hash, verify_qc
from .node import share_release_info


class LedgerClient:
    def __init__(self, network: dict, timeout: float = 10.0):
        self.network = network
        self.timeout = timeout
        self.urls = {n["id"]: n["url"].rstrip("/") for n in network["nodes"]}
        self.leader = network["nodes"][0]["id"]

    def _all(self, fn) -> dict:
        out = {}
        with ThreadPoolExecutor(max_workers=len(self.urls)) as pool:
            futs = {nid: pool.submit(fn, nid, url) for nid, url in self.urls.items()}
            for nid, fut in futs.items():
                try:
                    out[nid] = fut.result()
                except Exception as exc:
                    out[nid] = {"error": str(exc)}
        return out

    def status_all(self) -> dict:
        return self._all(lambda nid, url: net.get(f"{url}/status", 4))

    def tip(self) -> dict:
        """Tip agreed by the most nodes (must be at least a quorum)."""
        st = self.status_all()
        good = [(s["height"], s["tip_hash"]) for s in st.values() if "height" in s and s.get("self_check") == "ok"]
        if not good:
            raise SanketError("no ledger node is reachable")
        (height, h), count = Counter(good).most_common(1)[0]
        if count < self.network["quorum"]:
            best = max(good)
            height, h = best
        return {"height": height, "hash": h}

    def submit(self, entry: dict) -> dict:
        res = net.post(f"{self.urls[self.leader]}/submit", {"entry": entry}, self.timeout + 10)
        block, qc = res["block"], res["qc"]
        verify_qc(self.network, block, qc)                      # don't trust the leader: check signatures
        if block_hash(block) != res["hash"] or obj_hash(entry) not in [obj_hash(e) for e in block["entries"]]:
            raise SanketError("leader returned a block that does not contain our entry")
        return res

    def collect_shares(self, doc_id: str, session_id: str, kem_seed: bytes) -> list[tuple[int, bytes]]:
        res = self._all(lambda nid, url: net.post(f"{url}/release_share",
                                                  {"doc_id": doc_id, "session_id": session_id}, self.timeout))
        shares, errors = [], {}
        for nid, r in res.items():
            if "error" in r:
                errors[nid] = r["error"]
                continue
            y = pqc.open_sealed(kem_seed, r["sealed"], share_release_info(session_id, nid))
            shares.append((r["x"], y))
        if len(shares) < self.network["quorum"]:
            raise SanketError(f"only {len(shares)} key shares released, need {self.network['quorum']}: {errors}")
        return shares[: self.network["quorum"]]

    def find_all(self, commitment: str) -> dict:
        return self._all(lambda nid, url: net.get(f"{url}/find?commitment={commitment}", self.timeout))

    def chain(self, node_id: str, start: int = 0) -> list[dict]:
        return net.get(f"{self.urls[node_id]}/chain?from={start}", 30)["blocks"]

    def raw_chain(self, node_id: str) -> list[dict]:
        return net.get(f"{self.urls[node_id]}/raw_chain", 30)["blocks"]
