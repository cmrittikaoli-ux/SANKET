"""Sender side: encrypt a document once for many recipients.

Content key  K = KDF(K1 || K2)
  * K1 is wrapped separately to every authorised recipient with ML-KEM-768.
  * K2 is split with Shamir (k-of-n) between the ledger nodes, each share wrapped
    to that node's ML-KEM key.
A recipient therefore needs BOTH their own private key AND k ledger nodes to
release shares, and nodes only release after the recipient's signed decryption
record is committed. That is "no log, no key".
"""
from __future__ import annotations

import hashlib
import os

from . import pqc, shamir
from .identity import Identity, verify_cert
from .util import SanketError, b64d, b64e, canon, now, obj_hash, rand_hex, sha3_hex

CTX_PACKAGE = b"sanket/package/v1"
FORMAT = "sanket-package-v1"


def _k1_info(doc_id: str) -> bytes:
    return b"sanket/k1/" + doc_id.encode()


def share_info(doc_id: str, node_id: str) -> bytes:
    return b"sanket/k2share/" + doc_id.encode() + b"/" + node_id.encode()


def build_package(sender: Identity, network: dict, plaintext: bytes, filename: str,
                  recipient_certs: list[dict], max_opens: int = 5, valid_days: float = 30) -> dict:
    if sender.cert is None or sender.cert["body"]["role"] != "sender":
        raise SanketError("sender needs a CA certificate with role 'sender'")
    doc_id = rand_hex(16)
    k1, k2 = os.urandom(32), os.urandom(32)
    key = pqc.kdf(k1 + k2, b"sanket/content-key/" + doc_id.encode())
    ciphertext = pqc.aead_encrypt(key, plaintext, doc_id.encode())

    recipients = []
    for cert in recipient_certs:
        body = cert["body"]
        if body["role"] != "recipient":
            raise SanketError(f"{body['subject']} is not a recipient certificate")
        recipients.append({
            "subject": body["subject"], "serial": body["serial"], "cert": cert,
            "capsule": pqc.seal_to(b64d(body["kem_pub"]), k1, _k1_info(doc_id)),
        })

    nodes = network["nodes"]
    shares = shamir.split(k2, network["quorum"], len(nodes))
    node_shares = []
    for node, (x, y) in zip(nodes, shares):
        kem_pub = b64d(node["cert"]["body"]["kem_pub"])
        node_shares.append({"node_id": node["id"], "x": x,
                            "sealed": pqc.seal_to(kem_pub, y, share_info(doc_id, node["id"]))})

    created = now()
    header = {
        "format": FORMAT, "doc_id": doc_id, "filename": filename, "created_at": created,
        "sender_cert": sender.cert,
        "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
        "ciphertext_sha3": sha3_hex(canon(ciphertext)),
        "network_id": network["network_id"], "network_hash": obj_hash(network),
        "quorum": network["quorum"],
        "recipients": recipients, "node_shares": node_shares,
        "policy": {"max_opens": int(max_opens), "expires_at": created + valid_days * 86400},
    }
    sig = sender.sign(canon(header), CTX_PACKAGE)
    return {"header": header, "sender_sig": b64e(sig), "ciphertext": ciphertext}


def header_hash(header: dict) -> str:
    return obj_hash(header)


def verify_header(header: dict, sender_sig: str, ca_public: dict) -> dict:
    """Checks the sender's certificate and signature. Returns the sender cert body."""
    if header.get("format") != FORMAT:
        raise SanketError("not a sanket package")
    sender = verify_cert(header["sender_cert"], ca_public, "sender")
    if not pqc.verify(b64d(sender["sig_pub"]), canon(header), b64d(sender_sig), CTX_PACKAGE):
        raise SanketError("package header signature is invalid")
    return sender


def verify_package(pkg: dict, ca_public: dict) -> dict:
    verify_header(pkg["header"], pkg["sender_sig"], ca_public)
    if sha3_hex(canon(pkg["ciphertext"])) != pkg["header"]["ciphertext_sha3"]:
        raise SanketError("ciphertext does not match the signed header")
    return pkg["header"]


def find_recipient(header: dict, name: str) -> dict:
    for r in header["recipients"]:
        if r["subject"] == name:
            return r
    raise SanketError(f"{name} is not an authorised recipient of this document")


def recipient_k1(identity: Identity, header: dict) -> bytes:
    entry = find_recipient(header, identity.name)
    return pqc.open_sealed(identity.kem_seed, entry["capsule"], _k1_info(header["doc_id"]))


def decrypt_content(pkg: dict, k1: bytes, k2: bytes) -> bytes:
    doc_id = pkg["header"]["doc_id"]
    key = pqc.kdf(k1 + k2, b"sanket/content-key/" + doc_id.encode())
    return pqc.aead_decrypt(key, pkg["ciphertext"], doc_id.encode())
