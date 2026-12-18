"""One ledger node: its own ML-DSA/ML-KEM keys, its own append-only database.

Protocol (leader = first node in the signed network config):
  1. client  -> leader   /submit   signed entry
  2. leader  -> all      /propose  block        each node re-validates, signs a vote
  3. leader  -> all      /commit   block + QC   (QC = votes from >= quorum nodes)
  4. client  -> each     /release_share         node checks the "open" record is
                                                committed, then re-seals its key share
                                                to the recipient's ML-KEM key
"""
from __future__ import annotations

import json
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .. import pqc
from ..identity import load_allowlist, load_identity, load_network
from ..package import share_info
from ..util import SanketError, b64d, b64e, iso, now, obj_hash, read_json
from . import net
from .chain import ChainState, block_hash, make_vote, merkle_root
from .store import BlockStore

SHARE_WINDOW_S = 600       # key shares are released only shortly after the open is committed
VOTE_LOCK_S = 30


def share_release_info(session_id: str, node_id: str) -> bytes:
    return b"sanket/share-release/" + session_id.encode() + b"/" + node_id.encode()


class LedgerNode:
    def __init__(self, node_dir: str | Path, passphrase: str, network_path: str | Path, ca_public_path: str | Path):
        self.dir = Path(node_dir)
        self.ca_public = read_json(ca_public_path)
        self.network = load_network(network_path, self.ca_public)
        self.allowlist_path = Path(network_path).with_name("viewer_allowlist.json")
        self.identity = load_identity(self.dir, passphrase)
        self.node_id = self.identity.name
        ids = [n["id"] for n in self.network["nodes"]]
        if self.node_id not in ids:
            raise SanketError(f"{self.node_id} is not a member of the signed network config")
        if self.identity.cert is None or self.identity.cert["body"]["sig_pub"] != b64e(self.identity.sig_pub):
            raise SanketError("node certificate missing or does not match this node's keys")
        self.peers = {n["id"]: n["url"].rstrip("/") for n in self.network["nodes"] if n["id"] != self.node_id}
        self.is_leader = ids[0] == self.node_id
        self.lock = threading.RLock()
        self.submit_lock = threading.Lock()
        self.voted: dict[int, tuple[str, float]] = {}
        self.store = BlockStore(self.dir / "ledger.sqlite")
        self.self_check = "ok"
        self._load()

    # ------------------------------------------------------------ startup
    def _load(self) -> None:
        raw = self.store.load_all()
        state = ChainState(self.network, self.ca_public)
        if not raw:
            g = state.blocks[0]
            self.store.append(0, g["hash"], g["block"], g["qc"])
        else:
            try:
                if raw[0]["hash"] != state.blocks[0]["hash"] or raw[0]["block"] != state.blocks[0]["block"]:
                    raise SanketError("block 0: genesis does not match the signed network config")
                for item in raw[1:]:
                    if block_hash(item["block"]) != item["hash"]:
                        raise SanketError(f"block {item['block']['height']}: contents changed after commit")
                    state.append(item["block"], item["qc"])
            except Exception as exc:  # keep the valid prefix, report loudly
                self.self_check = f"TAMPERED: {exc}"
                self.log(f"!!! local chain failed verification: {exc}")
        state.viewer_allowlist = load_allowlist(self.allowlist_path, self.ca_public)
        self.state = state
        self.log(f"loaded chain height={state.height} tip={state.tip_hash[:16]} self_check={self.self_check}")

    def log(self, msg: str) -> None:
        print(f"[{time.strftime('%H:%M:%S')}] {self.node_id}: {msg}", flush=True)

    # ------------------------------------------------------------ helpers
    def _persist(self, block: dict, qc: dict) -> None:
        self.store.append(block["height"], block_hash(block), block, qc)

    def _commit_local(self, block: dict, qc: dict) -> None:
        if block["height"] > self.state.height + 1:
            self.sync()                                  # network calls happen without holding the lock
        with self.lock:
            if block["height"] <= self.state.height:
                if self.state.blocks[block["height"]]["hash"] == block_hash(block):
                    return
                raise SanketError("conflicting block at an already committed height")
            if self.self_check != "ok":
                raise SanketError(f"node refuses to extend a chain that failed self-check ({self.self_check})")
            self.state.append(block, qc)
            self._persist(block, qc)
            n = block["entries"][0]["record"]
            self.log(f"committed block {block['height']} ({n['type']}) hash={block_hash(block)[:16]}")

    def sync(self) -> None:
        """Fetch missing blocks from peers; every block must carry a valid quorum certificate."""
        if self.self_check != "ok":
            return
        for pid, url in self.peers.items():
            with self.lock:
                start = self.state.height + 1
            try:
                res = net.get(f"{url}/chain?from={start}", timeout=5)
            except SanketError:
                continue
            with self.lock:
                for item in res.get("blocks", []):
                    blk, qc = item["block"], item["qc"]
                    if blk["height"] != self.state.height + 1:
                        continue
                    try:
                        self.state.append(blk, qc)
                        self._persist(blk, qc)
                        self.log(f"synced block {blk['height']} from {pid}")
                    except SanketError as exc:
                        self.log(f"rejected block {blk['height']} from {pid}: {exc}")
                        break

    # ------------------------------------------------------------ endpoints
    def status(self) -> dict:
        return {"node": self.node_id, "leader": self.is_leader, "height": self.state.height,
                "tip_hash": self.state.tip_hash, "self_check": self.self_check, "time": now(),
                "network_hash": obj_hash(self.network)}

    def chain(self, start: int) -> dict:
        with self.lock:
            items = self.state.blocks[start:]
        return {"blocks": [{"block": i["block"], "qc": i["qc"], "hash": i["hash"]} for i in items]}

    def raw_chain(self) -> dict:
        """Exactly what is on disk (used by auditors to catch local tampering)."""
        return {"blocks": self.store.load_all()}

    def find(self, commitment: str) -> dict:
        with self.lock:
            loc = self.state.commitments.get(commitment)
            if not loc:
                return {"found": False}
            h, i = loc
            item = self.state.blocks[h]
            return {"found": True, "height": h, "index": i, "block": item["block"], "qc": item["qc"],
                    "hash": item["hash"]}

    def submit(self, entry: dict) -> dict:
        if not self.is_leader:
            raise SanketError("this node is not the leader")
        if self.self_check != "ok":
            raise SanketError("leader failed self-check")
        with self.submit_lock:
            with self.lock:
                t = now()
                self.state.fork().validate_entry(entry, t, admission=True)
                block = {"height": self.state.height + 1, "prev_hash": self.state.tip_hash, "proposed_at": t,
                         "leader": self.node_id, "entries": [entry],
                         "merkle_root": merkle_root([obj_hash(entry)])}
                self.state.validate_block(block, local_time=now())
            bhash = block_hash(block)
            votes = [make_vote(self.identity, self.node_id, bhash, block["height"], now())]
            errors = {}
            with ThreadPoolExecutor(max_workers=max(1, len(self.peers))) as pool:
                futs = {pid: pool.submit(net.post, f"{url}/propose", {"block": block}, 8)
                        for pid, url in self.peers.items()}
                for pid, fut in futs.items():
                    try:
                        votes.append(fut.result()["vote"])
                    except Exception as exc:
                        errors[pid] = str(exc)
            if len(votes) < self.network["quorum"]:
                raise SanketError(f"quorum not reached ({len(votes)}/{self.network['quorum']}): {errors}")
            qc = {"votes": votes}
            self._commit_local(block, qc)
            for pid, url in self.peers.items():
                threading.Thread(target=self._send_commit, args=(pid, url, block, qc), daemon=True).start()
            return {"block": block, "qc": qc, "hash": bhash, "votes": len(votes), "errors": errors}

    def _send_commit(self, pid, url, block, qc):
        try:
            net.post(f"{url}/commit", {"block": block, "qc": qc}, 8)
        except Exception as exc:
            self.log(f"commit to {pid} failed (it will sync later): {exc}")

    def propose(self, block: dict) -> dict:
        if self.self_check != "ok":
            raise SanketError(f"refusing to vote: {self.self_check}")
        if block["height"] > self.state.height + 1:
            self.sync()
        with self.lock:
            self.state.validate_block(block, local_time=now())
            bhash = block_hash(block)
            prev = self.voted.get(block["height"])
            if prev and prev[0] != bhash and now() - prev[1] < VOTE_LOCK_S:
                raise SanketError("already voted for a different block at this height")
            self.voted[block["height"]] = (bhash, now())
            return {"vote": make_vote(self.identity, self.node_id, bhash, block["height"], now())}

    def commit(self, block: dict, qc: dict) -> dict:
        self._commit_local(block, qc)
        return {"ok": True, "height": self.state.height}

    def release_share(self, doc_id: str, session_id: str) -> dict:
        if session_id not in self.state.sessions:
            self.sync()
        with self.lock:
            s = self.state.sessions.get(session_id)
            if not s or s["doc_id"] != doc_id:
                raise SanketError("no committed decryption record for this session (no log, no key)")
            item = self.state.blocks[s["height"]]
            if now() - item["block"]["proposed_at"] > SHARE_WINDOW_S:
                raise SanketError("session is too old; open the document again")
            entry = item["block"]["entries"][s["idx"]]
            header = self.state.docs[doc_id]["header"]
        mine = next((x for x in header["node_shares"] if x["node_id"] == self.node_id), None)
        if mine is None:
            raise SanketError("this node holds no share for the document")
        y = pqc.open_sealed(self.identity.kem_seed, mine["sealed"], share_info(doc_id, self.node_id))
        kem_pub = b64d(entry["cert"]["body"]["kem_pub"])
        sealed = pqc.seal_to(kem_pub, y, share_release_info(session_id, self.node_id))
        self.log(f"released key share for session {session_id[:8]} ({s['subject']})")
        return {"node": self.node_id, "x": mine["x"], "sealed": sealed}


# ---------------------------------------------------------------- HTTP wrapper
def make_handler(node: LedgerNode):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # silence default access log
            pass

        def _send(self, code: int, obj: dict):
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _run(self, fn):
            try:
                self._send(200, fn())
            except SanketError as exc:
                self._send(400, {"error": str(exc)})
            except Exception as exc:
                traceback.print_exc()
                self._send(500, {"error": f"internal error: {exc}"})

        def do_GET(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            routes = {
                "/status": lambda: node.status(),
                "/chain": lambda: node.chain(int(q.get("from", 0))),
                "/raw_chain": lambda: node.raw_chain(),
                "/find": lambda: node.find(q.get("commitment", "")),
            }
            fn = routes.get(u.path)
            self._run(fn) if fn else self._send(404, {"error": "not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            if length > 20_000_000:
                return self._send(413, {"error": "request too large"})
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"error": "bad json"})
            routes = {
                "/submit": lambda: node.submit(body["entry"]),
                "/propose": lambda: node.propose(body["block"]),
                "/commit": lambda: node.commit(body["block"], body["qc"]),
                "/release_share": lambda: node.release_share(body["doc_id"], body["session_id"]),
            }
            fn = routes.get(urlparse(self.path).path)
            self._run(fn) if fn else self._send(404, {"error": "not found"})

    return Handler


def serve(node_dir, passphrase, network_path, ca_public_path, host: str | None = None) -> None:
    node = LedgerNode(node_dir, passphrase, network_path, ca_public_path)
    me = next(n for n in node.network["nodes"] if n["id"] == node.node_id)
    u = urlparse(me["url"])
    bind = (host or u.hostname or "127.0.0.1", u.port or 8000)
    threading.Thread(target=_delayed_sync, args=(node,), daemon=True).start()
    httpd = ThreadingHTTPServer(bind, make_handler(node))
    node.log(f"listening on {bind[0]}:{bind[1]} ({'LEADER' if node.is_leader else 'follower'}), started {iso(now())}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        node.log("stopping")
    finally:
        httpd.server_close()
        node.store.close()


def _delayed_sync(node: LedgerNode) -> None:
    time.sleep(1.5)
    node.sync()
