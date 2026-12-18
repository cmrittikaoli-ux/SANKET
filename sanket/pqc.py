"""Post-quantum and symmetric cryptography wrappers.

NIST algorithms used:
  * ML-KEM-768  (FIPS 203)  key encapsulation   -> pyca/cryptography (OpenSSL)
  * ML-DSA-65   (FIPS 204)  signatures          -> pyca/cryptography (OpenSSL)
  * SLH-DSA-SHA2-192f (FIPS 205) root-of-trust signatures (CA) -> slh-dsa package
  * AES-256-GCM for bulk data, scrypt for passphrase-protected key stores.

Everything runs locally. No network, no cloud KMS.
"""
from __future__ import annotations

import json
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .util import SanketError, b64d, b64e

KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"
ROOT_ALG = "SLH-DSA-SHA2-192f"


# ---------------------------------------------------------------- ML-KEM-768
def kem_generate() -> tuple[bytes, bytes]:
    """Returns (private seed, public key)."""
    sk = mlkem.MLKEM768PrivateKey.generate()
    return sk.private_bytes_raw(), sk.public_key().public_bytes_raw()


def kem_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Returns (shared secret, ciphertext)."""
    pk = mlkem.MLKEM768PublicKey.from_public_bytes(public_key)
    shared, ct = pk.encapsulate()
    return shared, ct


def kem_decapsulate(private_seed: bytes, ciphertext: bytes) -> bytes:
    sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(private_seed)
    return sk.decapsulate(ciphertext)


# ---------------------------------------------------------------- ML-DSA-65
def sig_generate() -> tuple[bytes, bytes]:
    """Returns (private seed, public key)."""
    sk = mldsa.MLDSA65PrivateKey.generate()
    return sk.private_bytes_raw(), sk.public_key().public_bytes_raw()


def sig_public_from_seed(private_seed: bytes) -> bytes:
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(private_seed).public_key().public_bytes_raw()


def sign(private_seed: bytes, message: bytes, context: bytes) -> bytes:
    sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(private_seed)
    return sk.sign(message, context)


def verify(public_key: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message, context)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------- SLH-DSA (root of trust)
def _slh():
    from slhdsa import KeyPair, PublicKey, sha2_192f  # imported lazily: only the CA needs signing
    return KeyPair, PublicKey, sha2_192f


def root_generate() -> tuple[bytes, bytes]:
    KeyPair, _, par = _slh()
    kp = KeyPair.gen(par)
    return kp.digest(), kp.pub.digest()


def root_sign(private_digest: bytes, message: bytes, context: bytes) -> bytes:
    KeyPair, _, par = _slh()
    kp = KeyPair.from_digest(private_digest, par)
    return kp.sign_pure(message, randomize=True, ctx=context)


def root_verify(public_digest: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
    _, PublicKey, par = _slh()
    try:
        return bool(PublicKey.from_digest(public_digest, par).verify_pure(message, signature, ctx=context))
    except Exception:
        return False


# ---------------------------------------------------------------- symmetric
def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> dict:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return {"nonce": b64e(nonce), "ct": b64e(ct)}


def aead_decrypt(key: bytes, box: dict, aad: bytes = b"") -> bytes:
    try:
        return AESGCM(key).decrypt(b64d(box["nonce"]), b64d(box["ct"]), aad)
    except InvalidTag as exc:
        raise SanketError("decryption failed: wrong key or tampered data") from exc


def kdf(secret: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA3_256(), length=length, salt=None, info=info).derive(secret)


def seal_to(public_kem: bytes, data: bytes, info: bytes) -> dict:
    """Encrypt `data` so only the holder of the ML-KEM private key can open it."""
    shared, ct = kem_encapsulate(public_kem)
    box = aead_encrypt(kdf(shared, info), data, info)
    return {"kem_ct": b64e(ct), "box": box}


def open_sealed(private_kem_seed: bytes, sealed: dict, info: bytes) -> bytes:
    shared = kem_decapsulate(private_kem_seed, b64d(sealed["kem_ct"]))
    return aead_decrypt(kdf(shared, info), sealed["box"], info)


# ---------------------------------------------------------------- passphrase key store
_SCRYPT_N = 2 ** 15


def _pass_key(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=_SCRYPT_N, r=8, p=1).derive(passphrase.encode())


def lock_secrets(secrets_obj: dict, passphrase: str) -> dict:
    salt = os.urandom(16)
    box = aead_encrypt(_pass_key(passphrase, salt), json.dumps(secrets_obj).encode(), b"sanket/keystore")
    return {"kdf": "scrypt", "n": _SCRYPT_N, "r": 8, "p": 1, "salt": b64e(salt), "box": box}


def unlock_secrets(locked: dict, passphrase: str) -> dict:
    key = _pass_key(passphrase, b64d(locked["salt"]))
    try:
        raw = aead_decrypt(key, locked["box"], b"sanket/keystore")
    except SanketError as exc:
        raise SanketError("wrong passphrase or damaged key store") from exc
    return json.loads(raw)
