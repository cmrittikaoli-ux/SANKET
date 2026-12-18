"""Invisible forensic watermark, embedded in the rendered pixels at view time.

Payload: 64-bit random session code + Reed-Solomon parity (10 bytes) = 144 bits.

Two invisible layers, each a spread-spectrum pattern of +/-1 "chips":
  * LARGE layer: smooth low-frequency blobs in 48 px cells scattered over the
    whole page. Survives blur, resizing, JPEG and photographs.
  * SMALL layer: finer 16 px cells tiled in 192 px squares, so every tile holds
    all 144 bits. Survives cropping.

Extraction is "informed": the document owner has the original, so the leaked
image is first aligned to the original page with SIFT feature matching and a
RANSAC homography (handles scale, crop, rotation and camera perspective), then
the watermark is read from the difference.
"""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from functools import lru_cache

import cv2
import numpy as np
from reedsolo import ReedSolomonError, RSCodec

TAG_BYTES = 8
RS_PARITY = 10
NBITS = (TAG_BYTES + RS_PARITY) * 8   # 144

LAYERS = {
    #          cell  chip  blur   amplitude (grey levels)
    "large": dict(cell=48, sub=8, sigma=3.0, amp=1.9),
    "small": dict(cell=16, sub=4, sigma=1.0, amp=1.2, tile=12),
}
# Colour direction of the watermark signal. Mostly the blue channel with a small
# red/green counter-weight so that perceived brightness does not change: human
# vision is much less sensitive to fine blue-yellow variation than to brightness.
DIRECTION = np.array([0.13, 0.13, -1.0], dtype=np.float32)
LUM_MIX = 0.2    # fraction of signal also sent along plain brightness (helps greyscale leaks)
_rs = RSCodec(RS_PARITY)
MAX_ERASURES = 4
MIN_SIGNAL_Z = 1.6


# ---------------------------------------------------------------- payload coding
def encode_payload(tag: bytes) -> np.ndarray:
    code = bytes(_rs.encode(tag))
    bits = np.unpackbits(np.frombuffer(code, dtype=np.uint8))
    return bits.astype(np.float32) * 2 - 1           # {0,1} -> {-1,+1}


def decode_payload(soft: np.ndarray) -> tuple[bytes | None, int]:
    """soft: per-bit scores (sign = bit). Returns (tag or None, corrected byte count)."""
    hard = (soft > 0).astype(np.uint8)
    word = bytearray(np.packbits(hard).tobytes())
    try:
        msg, _, errata = _rs.decode(word)
        return bytes(msg), len(errata)
    except ReedSolomonError:
        pass
    # retry, marking the least reliable bytes as erasures (RS fixes twice as many erasures)
    rel = np.abs(soft).reshape(-1, 8).min(axis=1)
    order = list(np.argsort(rel))
    for k in range(2, MAX_ERASURES + 1):
        try:
            msg, _, errata = _rs.decode(word, erase_pos=[int(i) for i in order[:k]])
            return bytes(msg), len(errata)
        except ReedSolomonError:
            continue
    return None, 0


# ---------------------------------------------------------------- patterns
def _rng(doc_id: str, page: int, layer: str, salt: str = "") -> np.random.Generator:
    seed = hashlib.sha256(f"sanket-wm|{doc_id}|{page}|{layer}|{salt}".encode()).digest()
    return np.random.default_rng(int.from_bytes(seed[:8], "big"))


@lru_cache(maxsize=16)
def _patterns(shape: tuple[int, int], doc_id: str, page: int, layer: str, salt: str = ""):
    h, w = shape
    p = LAYERS[layer]
    rng = _rng(doc_id, page, layer, salt)
    ny, nx = math.ceil(h / p["sub"]), math.ceil(w / p["sub"])
    chips = rng.choice(np.array([-1.0, 1.0], dtype=np.float32), size=(ny, nx))
    chip = np.kron(chips, np.ones((p["sub"], p["sub"]), dtype=np.float32))[:h, :w]
    chip = cv2.GaussianBlur(chip, (0, 0), p["sigma"])
    chip = np.clip(chip / (chip.std() + 1e-9), -2.0, 2.0).astype(np.float32)

    cy, cx = math.ceil(h / p["cell"]), math.ceil(w / p["cell"])
    if layer == "large":
        cellbits = (rng.permutation(cy * cx) % NBITS).reshape(cy, cx)
    else:
        t = p["tile"]
        perm = rng.permutation(t * t).reshape(t, t)
        cellbits = perm[np.arange(cy)[:, None] % t, np.arange(cx)[None, :] % t]
    bitmap = np.kron(cellbits, np.ones((p["cell"], p["cell"]), dtype=np.int64))[:h, :w]
    return chip, bitmap.astype(np.int32)


def embed(base_rgb: np.ndarray, doc_id: str, page: int, tag: bytes) -> np.ndarray:
    """base_rgb: float32 page from render.base_pages(). Returns the watermarked uint8 RGB image."""
    h, w = base_rgb.shape[:2]
    bits = encode_payload(tag)
    delta = np.zeros((h, w), dtype=np.float32)
    for name, p in LAYERS.items():
        chip, bitmap = _patterns((h, w), doc_id, page, name)
        delta += p["amp"] * chip * bits[bitmap]
    out = base_rgb + delta[..., None] * _embed_vector()
    return np.clip(np.rint(out), 0, 255).astype(np.uint8)


def _embed_vector() -> np.ndarray:
    chroma = DIRECTION / np.linalg.norm(DIRECTION)
    lum = np.ones(3, np.float32) / np.sqrt(3)
    v = (1 - LUM_MIX) * chroma + LUM_MIX * lum
    return (v / np.linalg.norm(v) * np.sqrt(3)).astype(np.float32)   # same energy as a plain grey signal


# ---------------------------------------------------------------- alignment
_sift = None


def _features(gray_u8: np.ndarray):
    global _sift
    if _sift is None:
        _sift = cv2.SIFT_create(nfeatures=6000)
    return _sift.detectAndCompute(gray_u8, None)


def to_gray(img: np.ndarray) -> np.ndarray:
    if img.ndim == 2:
        return img.astype(np.float32)
    return cv2.cvtColor(img.astype(np.float32), cv2.COLOR_RGB2GRAY)


@dataclass
class Alignment:
    page: int
    homography: np.ndarray
    inliers: int
    matches: int


def align(leak_rgb: np.ndarray, originals: list[np.ndarray]) -> Alignment | None:
    lg = np.clip(to_gray(leak_rgb), 0, 255).astype(np.uint8)
    # normalise size so SIFT sees text at a similar scale
    kp_l, des_l = _features(lg)
    if des_l is None or len(kp_l) < 10:
        return None
    matcher = cv2.BFMatcher(cv2.NORM_L2)
    best = None
    for page, orig in enumerate(originals):
        og = np.clip(to_gray(orig), 0, 255).astype(np.uint8)
        kp_o, des_o = _cached_features(og.tobytes(), og.shape)
        if des_o is None:
            continue
        pairs = matcher.knnMatch(des_l, des_o, k=2)
        good = [m for m, n in (p for p in pairs if len(p) == 2) if m.distance < 0.75 * n.distance]
        if len(good) < 12:
            continue
        src = np.float32([kp_l[m.queryIdx].pt for m in good]).reshape(-1, 1, 2)
        dst = np.float32([kp_o[m.trainIdx].pt for m in good]).reshape(-1, 1, 2)
        H, inl = cv2.findHomography(src, dst, cv2.USAC_MAGSAC, 3.0, maxIters=5000, confidence=0.999)
        if H is None:
            continue
        n_in = int(inl.sum())
        if best is None or n_in > best.inliers:
            best = Alignment(page, H, n_in, len(good))
    if best is None or best.inliers < 15:
        return None
    return best


@lru_cache(maxsize=32)
def _cached_features(buf: bytes, shape: tuple):
    return _features(np.frombuffer(buf, dtype=np.uint8).reshape(shape))


# ---------------------------------------------------------------- extraction
@dataclass
class Extraction:
    tag: bytes | None
    page: int
    layer: str
    corrected_bytes: int
    mean_abs_z: float
    min_abs_z: float
    layer_scores: dict
    inliers: int
    coverage: float
    residual_vis: np.ndarray
    aligned_vis: np.ndarray


def _masked_blur(x: np.ndarray, m: np.ndarray, sigma: float) -> np.ndarray:
    num = cv2.GaussianBlur(x * m, (0, 0), sigma)
    den = cv2.GaussianBlur(m, (0, 0), sigma)
    return num / np.maximum(den, 1e-3)


def _channel_residual(obs: np.ndarray, ref: np.ndarray, valid: np.ndarray) -> np.ndarray:
    """Observed minus predicted for one colour channel, after undoing tone curve and lighting."""
    m = valid > 0
    bins = np.clip((ref[m] / 4).astype(int), 0, 63)
    counts = np.bincount(bins, minlength=64)
    sums = np.bincount(bins, weights=obs[m], minlength=64)
    have = counts > 20
    if have.sum() < 2:
        predicted = np.full_like(ref, float(np.median(obs[m])) if m.any() else 0.0)
    else:
        idx = np.nonzero(have)[0]
        lut = np.interp(np.arange(64), idx, sums[idx] / counts[idx]).astype(np.float32)
        predicted = np.interp(ref / 4.0, np.arange(64), lut).astype(np.float32)
    # camera exposure / vignetting: slowly varying gain between prediction and observation
    gain = _masked_blur(obs, valid, 40.0) / np.maximum(_masked_blur(predicted, valid, 40.0), 1.0)
    r = (obs - predicted * gain) * valid
    return r - _masked_blur(r, valid, 40.0) * valid


def _residual(leak_rgb: np.ndarray, orig: np.ndarray, H: np.ndarray):
    h, w = orig.shape[:2]
    leak = leak_rgb.astype(np.float32)
    if leak.ndim == 2:
        leak = np.repeat(leak[..., None], 3, axis=2)
    warped = cv2.warpPerspective(leak, H, (w, h), flags=cv2.INTER_CUBIC, borderValue=(0, 0, 0))
    valid = cv2.warpPerspective(np.ones(leak.shape[:2], np.float32), H, (w, h), flags=cv2.INTER_NEAREST)
    valid = cv2.erode((valid > 0.5).astype(np.uint8), np.ones((9, 9), np.uint8)).astype(np.float32)

    v = _embed_vector()
    v = v / np.linalg.norm(v)
    grey_leak = np.allclose(leak[..., 0], leak[..., 2])
    if grey_leak:            # greyscale leak: only the brightness part of the signal survives
        r = _channel_residual(to_gray(warped), to_gray(orig), valid)
    else:
        r = sum(v[c] * _channel_residual(warped[..., c], orig[..., c], valid) for c in range(3))
    # text edges: large residual from resampling blur, low watermark evidence -> down-weight
    og = to_gray(orig)
    gx = cv2.Sobel(og, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(og, cv2.CV_32F, 0, 1, ksize=3)
    grad = cv2.GaussianBlur(np.sqrt(gx * gx + gy * gy), (0, 0), 2.0)
    weight = valid / (1.0 + (grad / 12.0) ** 2)
    return r, weight, np.clip(to_gray(warped), 0, 255), valid


def _layer_soft(r, weight, chip, bitmap):
    prod = (r * weight * chip).ravel()
    energy = (weight * chip * chip).ravel()
    num = np.bincount(bitmap.ravel(), weights=prod, minlength=NBITS)
    den = np.bincount(bitmap.ravel(), weights=energy, minlength=NBITS)
    return num / np.maximum(den, 1e-6), den


def extract(leak_rgb: np.ndarray, originals: list[np.ndarray], doc_id: str) -> Extraction | None:
    al = align(leak_rgb, originals)
    if al is None:
        return None
    orig = originals[al.page]
    h, w = orig.shape[:2]
    r, weight, warped, valid = _residual(leak_rgb, orig, al.homography)
    coverage = float(valid.mean())

    zs, scores = {}, {}
    for name in LAYERS:
        chip, bitmap = _patterns((h, w), doc_id, al.page, name)
        soft, den = _layer_soft(r, weight, chip, bitmap)
        # null distribution: same statistic with decoy patterns that were never embedded
        nulls = []
        for d in range(3):
            dchip, dmap = _patterns((h, w), doc_id, al.page, name, salt=f"decoy{d}")
            nulls.append(_layer_soft(r, weight, dchip, dmap)[0])
        sigma0 = float(np.std(np.concatenate(nulls))) + 1e-9
        z = soft / sigma0
        zs[name] = z
        scores[name] = {"mean_abs_z": float(np.mean(np.abs(z))),
                        "est_amplitude": float(np.mean(np.abs(soft)))}

    # combine layers, weighting each by how much signal it shows above chance (~0.80 for noise)
    wts = {k: max(0.0, s["mean_abs_z"] - 0.85) for k, s in scores.items()}
    if sum(wts.values()) > 0:
        norm = math.sqrt(sum(v * v for v in wts.values()))
        combined = sum(wts[k] * zs[k] for k in zs) / norm
    else:
        combined = (zs["large"] + zs["small"]) / math.sqrt(2)

    tag, fixed, used = None, 0, "none"
    candidates = [] if max(s["mean_abs_z"] for s in scores.values()) < MIN_SIGNAL_Z else None
    for label, z in (candidates if candidates is not None else
                     (("combined", combined), ("large", zs["large"]), ("small", zs["small"]))):
        tag, fixed = decode_payload(z)
        if tag is not None:
            used = label
            final = z
            break
    else:
        final = combined

    vis = np.clip(128 + r * weight * 25.0, 0, 255).astype(np.uint8)
    return Extraction(tag=tag, page=al.page, layer=used, corrected_bytes=fixed,
                      mean_abs_z=float(np.mean(np.abs(final))), min_abs_z=float(np.min(np.abs(final))),
                      layer_scores=scores, inliers=al.inliers, coverage=coverage,
                      residual_vis=vis, aligned_vis=np.clip(warped, 0, 255).astype(np.uint8))


def bit_error_estimate(mean_abs_z: float) -> float:
    """Rough expected raw bit error rate given the average bit reliability."""
    return 0.5 * math.erfc(mean_abs_z / math.sqrt(2))
