"""Ledger data model and validation rules, shared by nodes, clients and auditors.

A block holds signed entries. A block only counts once it carries a quorum
certificate (QC): ML-DSA signatures from at least `quorum` distinct nodes over
the block hash. Every node replays the same rules, so a single node (or a single
admin) cannot add, change or remove history on its own.
"""
from __future__ import annotations

import statistics
from copy import deepcopy

from .. import pqc
from ..identity import node_keys, verify_cert
from ..package import header_hash, verify_header
from ..util import SanketError, b64d, b64e, canon, obj_hash, sha3_hex

CTX_RECORD = b"sanket/record/v1"
CTX_VOTE = b"sanket/vote/v1"
ZERO = "0" * 64
TIP_FRESHNESS = 25          # an "open" must reference one of the last N blocks
EVENTS = {"printscreen_key", "snip_shortcut", "windows_key", "alt_tab", "focus_lost",
          "focus_returned", "close_attempt", "capture_protection_unavailable", "closed"}


# ---------------------------------------------------------------- entries
def sign_entry(identity, record: dict) -> dict:
    record = dict(record)
    record["signer_serial"] = identity.cert["body"]["serial"]
    return {"record": record, "sig": b64e(identity.sign(canon(record), CTX_RECORD)), "cert": identity.cert}


def tag_commitment(doc_id: str, tag: bytes) -> str:
    """One-way fingerprint of the session watermark code. The ledger only ever sees this."""
    return sha3_hex(b"sanket/tag/v1|" + doc_id.encode() + b"|" + tag)


# ---------------------------------------------------------------- merkle
def merkle_root(leaves: list[str]) -> str:
    if not leaves:
        return ZERO
    level = leaves[:]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha3_hex(bytes.fromhex(level[i]) + bytes.fromhex(level[i + 1])) for i in range(0, len(level), 2)]
    return level[0]


def merkle_proof(leaves: list[str], index: int) -> list[tuple[str, str]]:
    proof, level, i = [], leaves[:], index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sib = i ^ 1
        proof.append(("L" if sib < i else "R", level[sib]))
        level = [sha3_hex(bytes.fromhex(level[j]) + bytes.fromhex(level[j + 1])) for j in range(0, len(level), 2)]
        i //= 2
    return proof


def merkle_verify(leaf: str, proof: list, root: str) -> bool:
    h = leaf
    for side, sib in proof:
        h = sha3_hex(bytes.fromhex(sib) + bytes.fromhex(h)) if side == "L" else sha3_hex(bytes.fromhex(h) + bytes.fromhex(sib))
    return h == root


# ---------------------------------------------------------------- blocks and QCs
def genesis_block(network: dict) -> dict:
    return {"height": 0, "prev_hash": ZERO, "proposed_at": network["signed_at"], "leader": "genesis",
            "entries": [], "merkle_root": ZERO, "network_hash": obj_hash(network)}


def block_hash(block: dict) -> str:
    return obj_hash(block)


def vote_message(bhash: str, height: int, node_id: str, node_time: float) -> bytes:
    return canon({"block_hash": bhash, "height": height, "node": node_id, "node_time": node_time})


def make_vote(node_identity, node_id: str, bhash: str, height: int, node_time: float) -> dict:
    sig = node_identity.sign(vote_message(bhash, height, node_id, node_time), CTX_VOTE)
    return {"node": node_id, "node_time": node_time, "sig": b64e(sig)}


def verify_qc(network: dict, block: dict, qc: dict) -> float:
    """Returns the quorum time (median of voter clocks). Raises if the QC is not valid."""
    if block["height"] == 0:
        if block != genesis_block(network):
            raise SanketError("genesis block does not match the signed network config")
        return block["proposed_at"]
    keys = node_keys(network)
    bhash = block_hash(block)
    good = {}
    for v in qc.get("votes", []):
        pub = keys.get(v["node"])
        if pub and v["node"] not in good and pqc.verify(
                pub, vote_message(bhash, block["height"], v["node"], v["node_time"]), b64d(v["sig"]), CTX_VOTE):
            good[v["node"]] = v["node_time"]
    if len(good) < network["quorum"]:
        raise SanketError(f"block {block['height']}: only {len(good)} valid node signatures, "
                             f"quorum is {network['quorum']}")
    return statistics.median(good.values())


# ---------------------------------------------------------------- replayable state machine
class ChainState:
    """Everything a node derives from the chain. Rebuilt by replaying blocks."""

    def __init__(self, network: dict, ca_public: dict):
        self.network = network
        self.ca_public = ca_public
        self.blocks: list[dict] = []      # {"block", "qc", "hash"}
        self.docs: dict[str, dict] = {}   # doc_id -> {"header", "sender_serial"}
        self.sessions: dict[str, dict] = {}
        self.opens: dict[tuple, int] = {}
        self.revoked: set[tuple] = set()
        self.commitments: dict[str, tuple[int, int]] = {}
        self._cert_ok: set[str] = set()
        self.viewer_allowlist: list[str] | None = None   # set by live nodes; checked only at admission
        g = genesis_block(network)
        self.blocks.append({"block": g, "qc": {"genesis": True}, "hash": block_hash(g)})

    # -- info
    @property
    def height(self) -> int:
        return self.blocks[-1]["block"]["height"]

    @property
    def tip_hash(self) -> str:
        return self.blocks[-1]["hash"]

    def leader(self) -> str:
        return self.network["nodes"][0]["id"]

    # -- entry rules
    def _signer(self, entry: dict) -> dict:
        cert = entry["cert"]
        body = cert["body"]
        key = obj_hash(cert)
        if key not in self._cert_ok:
            verify_cert(cert, self.ca_public)
            self._cert_ok.add(key)
        rec = entry["record"]
        if rec.get("signer_serial") != body["serial"]:
            raise SanketError("entry signer does not match certificate")
        if not pqc.verify(b64d(body["sig_pub"]), canon(rec), b64d(entry["sig"]), CTX_RECORD):
            raise SanketError(f"invalid ML-DSA signature on {rec.get('type')} entry by {body['subject']}")
        return body

    def validate_entry(self, entry: dict, block_time: float, admission: bool = False) -> None:
        """admission=True for live voting: also apply rules that depend on the node's current policy."""
        signer = self._signer(entry)
        rec = entry["record"]
        kind = rec.get("type")
        skew = self.network.get("max_skew_s", 300)
        if abs(rec.get("time", 0) - block_time) > skew:
            raise SanketError("entry timestamp is too far from quorum time")

        if kind == "distribute":
            if signer["role"] != "sender":
                raise SanketError("only a sender can distribute")
            header = rec["header"]
            verify_header(header, rec["header_sig"], self.ca_public)
            if header["sender_cert"]["body"]["serial"] != signer["serial"]:
                raise SanketError("distribution must be signed by the document's sender")
            if header["network_hash"] != obj_hash(self.network):
                raise SanketError("document was prepared for a different ledger network")
            if rec["doc_id"] != header["doc_id"] or header["doc_id"] in self.docs:
                raise SanketError("duplicate or mismatched document id")
            return

        doc = self.docs.get(rec.get("doc_id"))
        if doc is None:
            raise SanketError("unknown document (no distribution record on the ledger)")
        header = doc["header"]

        if kind == "open":
            if signer["role"] != "recipient":
                raise SanketError("only recipients can open documents")
            allowed = {r["subject"]: r["serial"] for r in header["recipients"]}
            if allowed.get(signer["subject"]) != signer["serial"]:
                raise SanketError(f"{signer['subject']} is not authorised for this document")
            if (rec["doc_id"], signer["subject"]) in self.revoked:
                raise SanketError(f"access for {signer['subject']} has been revoked")
            if block_time > header["policy"]["expires_at"]:
                raise SanketError("document access has expired")
            if self.opens.get((rec["doc_id"], signer["subject"]), 0) >= header["policy"]["max_opens"]:
                raise SanketError("view limit reached for this recipient")
            if rec["header_hash"] != header_hash(header):
                raise SanketError("record refers to a different package header")
            if rec["session_id"] in self.sessions:
                raise SanketError("session id reused")
            if len(rec.get("tag_commitment", "")) != 64:
                raise SanketError("missing watermark commitment")
            tip = rec["ledger_tip"]
            if not (0 <= tip["height"] <= self.height) or self.blocks[tip["height"]]["hash"] != tip["hash"]:
                raise SanketError("record references a ledger state this node does not have")
            if self.height - tip["height"] > TIP_FRESHNESS:
                raise SanketError("record references a stale ledger state")
            if admission and self.viewer_allowlist is not None and rec.get("viewer_hash") not in self.viewer_allowlist:
                raise SanketError("viewer fingerprint is not on the approved list (modified viewer?)")
            return

        if kind == "event":
            s = self.sessions.get(rec.get("session_id"))
            if not s or s["subject"] != signer["subject"] or s["doc_id"] != rec["doc_id"]:
                raise SanketError("event does not belong to a known session of this signer")
            if rec.get("event") not in EVENTS:
                raise SanketError("unknown event type")
            return

        if kind == "revoke":
            if signer["serial"] != doc["sender_serial"]:
                raise SanketError("only the document's sender can revoke access")
            if rec["subject"] not in {r["subject"] for r in header["recipients"]}:
                raise SanketError("cannot revoke someone who is not a recipient")
            return

        raise SanketError(f"unknown entry type {kind}")

    def _apply_entry(self, entry: dict, height: int, idx: int) -> None:
        rec = entry["record"]
        subject = entry["cert"]["body"]["subject"]
        kind = rec["type"]
        if kind == "distribute":
            self.docs[rec["doc_id"]] = {"header": rec["header"], "sender_serial": entry["cert"]["body"]["serial"]}
        elif kind == "open":
            key = (rec["doc_id"], subject)
            self.opens[key] = self.opens.get(key, 0) + 1
            self.sessions[rec["session_id"]] = {"subject": subject, "doc_id": rec["doc_id"],
                                                "height": height, "idx": idx}
            self.commitments[rec["tag_commitment"]] = (height, idx)
        elif kind == "revoke":
            self.revoked.add((rec["doc_id"], rec["subject"]))

    # -- blocks
    def validate_block(self, block: dict, local_time: float | None = None) -> None:
        if block["height"] != self.height + 1:
            raise SanketError(f"expected height {self.height + 1}, got {block['height']}")
        if block["prev_hash"] != self.tip_hash:
            raise SanketError("block does not extend this node's chain")
        if block["leader"] != self.leader():
            raise SanketError("block not proposed by the designated leader")
        if not block["entries"]:
            raise SanketError("empty block")
        if block["merkle_root"] != merkle_root([obj_hash(e) for e in block["entries"]]):
            raise SanketError("merkle root mismatch")
        if local_time is not None and abs(block["proposed_at"] - local_time) > self.network.get("max_skew_s", 300):
            raise SanketError("proposal time is too far from this node's clock")
        scratch = self.fork()
        for i, e in enumerate(block["entries"]):
            scratch.validate_entry(e, block["proposed_at"], admission=local_time is not None)
            scratch._apply_entry(e, block["height"], i)

    def append(self, block: dict, qc: dict, check_rules: bool = True) -> None:
        if check_rules:
            self.validate_block(block)
        verify_qc(self.network, block, qc)
        for i, e in enumerate(block["entries"]):
            self._apply_entry(e, block["height"], i)
        self.blocks.append({"block": block, "qc": qc, "hash": block_hash(block)})

    def fork(self) -> "ChainState":
        """Cheap copy for trial validation (shares immutable blocks)."""
        c = ChainState.__new__(ChainState)
        c.network, c.ca_public = self.network, self.ca_public
        c.blocks = list(self.blocks)
        c.docs = dict(self.docs)
        c.sessions = dict(self.sessions)
        c.opens = dict(self.opens)
        c.revoked = set(self.revoked)
        c.commitments = dict(self.commitments)
        c._cert_ok = self._cert_ok
        c.viewer_allowlist = self.viewer_allowlist
        return c

    def entry_at(self, height: int, idx: int) -> dict:
        return self.blocks[height]["block"]["entries"][idx]


def replay(network: dict, ca_public: dict, blocks: list[dict]) -> ChainState:
    """Rebuild and fully re-verify a chain from raw stored blocks. Raises on the first problem."""
    state = ChainState(network, ca_public)
    for i, item in enumerate(blocks):
        block, qc, stored_hash = item["block"], item["qc"], item.get("hash")
        if block_hash(block) != stored_hash:
            raise SanketError(f"block {i}: stored hash does not match its contents (edited after commit)")
        if i == 0:
            if block != genesis_block(network):
                raise SanketError("genesis block mismatch")
            continue
        state.append(deepcopy(block), qc)
    return state
