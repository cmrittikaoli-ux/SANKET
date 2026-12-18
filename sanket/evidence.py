"""Self-contained evidence bundle, verifiable offline by anyone.

The bundle carries everything needed: the extracted code, the signed decryption
record, the recipient's certificate, the block with its Merkle proof and quorum
certificate, every block from there to the ledger tip, the CA-signed network
config and the CA public key. `verify_bundle` trusts none of the operators: it
only trusts the CA public key (which you can compare with the printed copy).
"""
from __future__ import annotations

from . import pqc
from .identity import CTX_NETWORK, verify_cert
from .ledger.chain import CTX_RECORD, block_hash, merkle_verify, tag_commitment, verify_qc
from .util import SanketError, b64d, canon, iso, obj_hash, read_json, sha3_hex


def verify_bundle(bundle: dict, ca_public: dict | None = None) -> list[tuple[str, bool, str]]:
    """Returns a list of (check, passed, detail). Pass your own trusted CA key if you have it."""
    checks = []

    def check(name, fn):
        try:
            detail = fn() or ""
            checks.append((name, True, detail))
        except Exception as exc:
            checks.append((name, False, str(exc)))

    ca = ca_public or bundle["ca_public"]
    net_signed = bundle["network_signed"]
    network = net_signed["body"]
    entry = bundle["entry"]
    rec = entry["record"]
    ext = bundle["extraction"]
    led = bundle["ledger"]
    blocks = led["blocks_to_tip"]

    def _net():
        if not pqc.root_verify(b64d(ca["pub"]), canon(network), b64d(net_signed["ca_sig"]), CTX_NETWORK):
            raise SanketError("network config signature invalid")
        return f"{len(network['nodes'])} nodes, quorum {network['quorum']}"
    check("Ledger network config is signed by the CA root key (SLH-DSA)", _net)

    def _commit():
        c = tag_commitment(bundle["document"]["doc_id"], bytes.fromhex(ext["tag_hex"]))
        if c != rec["tag_commitment"] or c != ext["commitment"]:
            raise SanketError("extracted code does not match the committed fingerprint")
        return f"SHA3-256 fingerprint {c[:16]}... matches"
    check("Code extracted from the leak matches the fingerprint in the signed record", _commit)

    def _cert():
        body = verify_cert(entry["cert"], ca, "recipient")
        return f"{body['subject']} (serial {body['serial']})"
    check("Recipient certificate is signed by the CA root key (SLH-DSA)", _cert)

    def _sig():
        body = entry["cert"]["body"]
        if rec.get("signer_serial") != body["serial"]:
            raise SanketError("signer serial mismatch")
        if not pqc.verify(b64d(body["sig_pub"]), canon(rec), b64d(entry["sig"]), CTX_RECORD):
            raise SanketError("ML-DSA signature does not verify")
        return "only the holder of this recipient's private key could have produced it"
    check("Decryption record carries the recipient's own ML-DSA-65 signature", _sig)

    def _doc():
        if rec["doc_id"] != bundle["document"]["doc_id"] or rec["type"] != "open":
            raise SanketError("record is not an 'open' of this document")
        return bundle["document"]["filename"]
    check("Record is a decryption of this document", _doc)

    def _merkle():
        first = blocks[0]["block"]
        leaves_root = first["merkle_root"]
        if not merkle_verify(obj_hash(entry), led["merkle_proof"], leaves_root):
            raise SanketError("Merkle proof fails")
        if first["entries"][led["index"]] != entry:
            raise SanketError("entry not at stated position")
        return f"block {first['height']}, position {led['index']}"
    check("Record is included in a ledger block (Merkle proof)", _merkle)

    def _qc():
        t = verify_qc(network, blocks[0]["block"], blocks[0]["qc"])
        n = len(blocks[0]["qc"]["votes"])
        return f"{n} node signatures (quorum {network['quorum']}), quorum time {iso(t)}"
    check("Block was approved by a quorum of independent ledger nodes (ML-DSA)", _qc)

    def _chain():
        for prev, cur in zip(blocks, blocks[1:]):
            if cur["block"]["prev_hash"] != block_hash(prev["block"]) or cur["block"]["height"] != prev["block"]["height"] + 1:
                raise SanketError(f"broken link at block {cur['block']['height']}")
            verify_qc(network, cur["block"], cur["qc"])
        tip = blocks[-1]["block"]
        return f"linked through {len(blocks) - 1} later blocks to tip {tip['height']} ({block_hash(tip)[:16]}...)"
    check("Block is part of the quorum-approved chain up to the current tip", _chain)

    def _confirm():
        conf = led.get("node_confirmations", {})
        agree = [n for n, h in conf.items() if h == block_hash(blocks[0]["block"])]
        if len(agree) < network["quorum"]:
            raise SanketError(f"only {len(agree)} nodes confirmed at investigation time")
        return f"confirmed by {', '.join(sorted(agree))}"
    check("Independent nodes returned the same block during the investigation", _confirm)
    return checks


def bundle_digest(bundle: dict) -> str:
    return sha3_hex(canon(bundle))


def load_and_verify(path: str, ca_public_path: str | None = None) -> list[tuple[str, bool, str]]:
    bundle = read_json(path)
    ca = read_json(ca_public_path) if ca_public_path else None
    return verify_bundle(bundle, ca)
