"""Identities, the offline certificate authority, and the signed network config.

Key rule (fixes the "who generated my key?" problem): every party generates its
own key pairs on its own machine. Only PUBLIC keys ever leave that machine
(e.g. carried to the CA on a USB stick). The CA signs a certificate over those
public keys and never sees a private key, so it cannot sign in anyone's name.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import pqc
from .util import SanketError, b64d, b64e, canon, now, rand_hex, read_json, write_json

CTX_CERT = b"sanket/cert/v1"
CTX_NETWORK = b"sanket/network/v1"
CTX_ALLOWLIST = b"sanket/viewer-allowlist/v1"
ROLES = {"recipient", "sender", "node", "auditor"}


# ---------------------------------------------------------------- parties
@dataclass
class Identity:
    name: str
    role: str
    kem_seed: bytes
    sig_seed: bytes
    kem_pub: bytes
    sig_pub: bytes
    cert: dict | None

    def sign(self, message: bytes, context: bytes) -> bytes:
        return pqc.sign(self.sig_seed, message, context)


def create_identity(folder: str | Path, name: str, role: str, passphrase: str) -> dict:
    """Generate key pairs locally. Private keys are stored passphrase-encrypted."""
    if role not in ROLES:
        raise SanketError(f"unknown role {role}")
    folder = Path(folder)
    if (folder / "keystore.json").exists():
        raise SanketError(f"{folder} already holds a key store")
    kem_seed, kem_pub = pqc.kem_generate()
    sig_seed, sig_pub = pqc.sig_generate()
    write_json(folder / "keystore.json", {
        "name": name, "role": role,
        "locked": pqc.lock_secrets({"kem_seed": b64e(kem_seed), "sig_seed": b64e(sig_seed)}, passphrase),
    })
    public = {"name": name, "role": role, "kem_alg": pqc.KEM_ALG, "sig_alg": pqc.SIG_ALG,
              "kem_pub": b64e(kem_pub), "sig_pub": b64e(sig_pub), "created_at": now()}
    write_json(folder / "public.json", public)
    return public


def load_identity(folder: str | Path, passphrase: str) -> Identity:
    folder = Path(folder)
    ks = read_json(folder / "keystore.json")
    sec = pqc.unlock_secrets(ks["locked"], passphrase)
    public = read_json(folder / "public.json")
    cert_path = folder / "cert.json"
    return Identity(
        name=ks["name"], role=ks["role"],
        kem_seed=b64d(sec["kem_seed"]), sig_seed=b64d(sec["sig_seed"]),
        kem_pub=b64d(public["kem_pub"]), sig_pub=b64d(public["sig_pub"]),
        cert=read_json(cert_path) if cert_path.exists() else None,
    )


# ---------------------------------------------------------------- certificate authority
def ca_init(folder: str | Path, name: str, passphrase: str) -> dict:
    folder = Path(folder)
    if (folder / "ca_keystore.json").exists():
        raise SanketError("CA already initialised")
    priv, pub = pqc.root_generate()
    write_json(folder / "ca_keystore.json", {"name": name, "locked": pqc.lock_secrets({"root": b64e(priv)}, passphrase)})
    ca_public = {"name": name, "alg": pqc.ROOT_ALG, "pub": b64e(pub), "created_at": now()}
    write_json(folder / "ca_public.json", ca_public)
    write_json(folder / "issued.json", [])
    return ca_public


def _ca_secret(folder: Path, passphrase: str) -> bytes:
    ks = read_json(folder / "ca_keystore.json")
    return b64d(pqc.unlock_secrets(ks["locked"], passphrase)["root"])


def ca_certify(ca_folder: str | Path, passphrase: str, public: dict) -> dict:
    """Sign a certificate over a party's PUBLIC keys (the private keys never reach the CA)."""
    ca_folder = Path(ca_folder)
    ca_public = read_json(ca_folder / "ca_public.json")
    body = {
        "serial": rand_hex(8), "subject": public["name"], "role": public["role"],
        "kem_alg": public["kem_alg"], "sig_alg": public["sig_alg"],
        "kem_pub": public["kem_pub"], "sig_pub": public["sig_pub"],
        "issuer": ca_public["name"], "issued_at": now(),
    }
    sig = pqc.root_sign(_ca_secret(ca_folder, passphrase), canon(body), CTX_CERT)
    cert = {"body": body, "ca_sig": b64e(sig)}
    issued = read_json(ca_folder / "issued.json")
    issued.append({"serial": body["serial"], "subject": body["subject"], "role": body["role"]})
    write_json(ca_folder / "issued.json", issued)
    return cert


def verify_cert(cert: dict, ca_public: dict, role: str | None = None) -> dict:
    body = cert["body"]
    if not pqc.root_verify(b64d(ca_public["pub"]), canon(body), b64d(cert["ca_sig"]), CTX_CERT):
        raise SanketError(f"certificate for {body.get('subject')} is not signed by the CA")
    if role and body["role"] != role:
        raise SanketError(f"{body['subject']} has role {body['role']}, expected {role}")
    return body


# ---------------------------------------------------------------- network config
def sign_network(ca_folder: str | Path, passphrase: str, network: dict) -> dict:
    body = dict(network)
    body["signed_at"] = now()
    sig = pqc.root_sign(_ca_secret(Path(ca_folder), passphrase), canon(body), CTX_NETWORK)
    return {"body": body, "ca_sig": b64e(sig)}


def load_network(path: str | Path, ca_public: dict) -> dict:
    signed = read_json(path)
    body = signed["body"]
    if not pqc.root_verify(b64d(ca_public["pub"]), canon(body), b64d(signed["ca_sig"]), CTX_NETWORK):
        raise SanketError("network config is not signed by the CA")
    for node in body["nodes"]:
        verify_cert(node["cert"], ca_public, "node")
    if not 1 <= body["quorum"] <= len(body["nodes"]):
        raise SanketError("invalid quorum")
    return body


def node_keys(network: dict) -> dict[str, bytes]:
    """node id -> ML-DSA public key."""
    return {n["id"]: b64d(n["cert"]["body"]["sig_pub"]) for n in network["nodes"]}


# ---------------------------------------------------------------- approved viewer builds
def sign_allowlist(ca_folder: str | Path, passphrase: str, hashes: list[str]) -> dict:
    body = {"viewer_hashes": sorted(set(hashes)), "signed_at": now()}
    sig = pqc.root_sign(_ca_secret(Path(ca_folder), passphrase), canon(body), CTX_ALLOWLIST)
    return {"body": body, "ca_sig": b64e(sig)}


def load_allowlist(path: str | Path, ca_public: dict) -> list[str] | None:
    path = Path(path)
    if not path.exists():
        return None
    signed = read_json(path)
    if not pqc.root_verify(b64d(ca_public["pub"]), canon(signed["body"]), b64d(signed["ca_sig"]), CTX_ALLOWLIST):
        raise SanketError("viewer allow-list is not signed by the CA")
    return signed["body"]["viewer_hashes"]
