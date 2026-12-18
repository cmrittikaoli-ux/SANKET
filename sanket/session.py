"""Recipient-side open protocol ("no log, no key"), plus sender-side ledger actions.

open_document():
  1. verify the package (sender certificate + ML-DSA signature)
  2. unwrap K1 with the recipient's own ML-KEM key
  3. invent a random session watermark code; put only its hash on the ledger
  4. sign the decryption record with the recipient's own ML-DSA key
     (the record also commits to the current ledger tip)
  5. ledger quorum commits the record
  6. collect k key shares from the nodes -> K2
  7. decrypt in memory; the plaintext never touches the disk
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from . import shamir
from .fingerprint import viewer_fingerprint
from .identity import Identity
from .ledger.chain import sign_entry, tag_commitment
from .ledger.client import LedgerClient
from .package import decrypt_content, header_hash, recipient_k1, verify_package
from .util import SanketError, now, rand_hex

TAG_BYTES = 8   # 64-bit session code embedded in the watermark


@dataclass
class Session:
    doc_id: str
    session_id: str
    tag: bytes
    commitment: str
    plaintext: bytes
    filename: str
    block_height: int
    block_hash: str
    votes: int
    identity: Identity
    client: LedgerClient
    events_sent: list = field(default_factory=list)


def open_document(pkg: dict, identity: Identity, network: dict, ca_public: dict,
                  viewer_hash: str | None = None, progress=lambda msg: None) -> Session:
    if identity.cert is None or identity.cert["body"]["role"] != "recipient":
        raise SanketError("this key store has no recipient certificate")
    progress("Checking the sender's signature")
    header = verify_package(pkg, ca_public)
    k1 = recipient_k1(identity, header)

    client = LedgerClient(network)
    progress("Reading the ledger state")
    tip = client.tip()
    session_id = rand_hex(16)
    tag = os.urandom(TAG_BYTES)
    commitment = tag_commitment(header["doc_id"], tag)
    record = {
        "type": "open", "doc_id": header["doc_id"], "header_hash": header_hash(header),
        "session_id": session_id, "tag_commitment": commitment, "ledger_tip": tip,
        "viewer_hash": viewer_hash or viewer_fingerprint(), "time": now(), "nonce": rand_hex(8),
    }
    progress("Signing the decryption record with your ML-DSA key")
    entry = sign_entry(identity, record)
    progress("Waiting for the ledger quorum to commit the record")
    res = client.submit(entry)
    progress("Collecting key shares from the ledger nodes")
    shares = client.collect_shares(header["doc_id"], session_id, identity.kem_seed)
    k2 = shamir.combine(shares)
    progress("Decrypting in memory")
    plaintext = decrypt_content(pkg, k1, k2)
    return Session(doc_id=header["doc_id"], session_id=session_id, tag=tag, commitment=commitment,
                   plaintext=plaintext, filename=header["filename"], block_height=res["block"]["height"],
                   block_hash=res["hash"], votes=res["votes"], identity=identity, client=client)


def log_event(session: Session, event: str, detail: str = "") -> dict:
    rec = {"type": "event", "doc_id": session.doc_id, "session_id": session.session_id,
           "event": event, "detail": detail[:200], "time": now(), "nonce": rand_hex(8)}
    res = session.client.submit(sign_entry(session.identity, rec))
    session.events_sent.append(event)
    return res


def distribute(pkg: dict, sender: Identity, network: dict) -> dict:
    rec = {"type": "distribute", "doc_id": pkg["header"]["doc_id"], "header": pkg["header"],
           "header_sig": pkg["sender_sig"], "time": now()}
    return LedgerClient(network).submit(sign_entry(sender, rec))


def revoke(doc_id: str, subject: str, sender: Identity, network: dict, reason: str = "") -> dict:
    rec = {"type": "revoke", "doc_id": doc_id, "subject": subject, "reason": reason, "time": now()}
    return LedgerClient(network).submit(sign_entry(sender, rec))
