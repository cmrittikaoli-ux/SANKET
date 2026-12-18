"""Simulated leak transformations, used to MEASURE watermark robustness.

These are simulations. A real phone photo should also be tested by hand and
reported separately.
"""
from __future__ import annotations

import cv2
import numpy as np


def jpeg(img: np.ndarray, quality: int) -> np.ndarray:
    ok, buf = cv2.imencode(".jpg", cv2.cvtColor(img, cv2.COLOR_RGB2BGR), [cv2.IMWRITE_JPEG_QUALITY, quality])
    return cv2.cvtColor(cv2.imdecode(buf, cv2.IMREAD_COLOR), cv2.COLOR_BGR2RGB)


def resize(img: np.ndarray, scale: float) -> np.ndarray:
    h, w = img.shape[:2]
    return cv2.resize(img, (max(1, int(w * scale)), max(1, int(h * scale))),
                      interpolation=cv2.INTER_AREA if scale < 1 else cv2.INTER_CUBIC)


def screenshot(img: np.ndarray, scale: float = 0.62, quality: int | None = None) -> np.ndarray:
    """Page shown on a screen at `scale`, inside a window frame, optionally saved as JPEG."""
    page = resize(img, scale)
    h, w = page.shape[:2]
    canvas = np.full((h + 140, w + 420, 3), 32, np.uint8)
    canvas[90:90 + h, 210:210 + w] = page
    return jpeg(canvas, quality) if quality else canvas


def crop(img: np.ndarray, frac: float, seed: int = 0) -> np.ndarray:
    """Keep a random window covering `frac` of the page area."""
    rng = np.random.default_rng(seed)
    h, w = img.shape[:2]
    s = np.sqrt(frac)
    ch, cw = int(h * s), int(w * s)
    y, x = rng.integers(0, h - ch + 1), rng.integers(0, w - cw + 1)
    return img[y:y + ch, x:x + cw].copy()


def photo(img: np.ndarray, seed: int = 0, tilt: float = 0.06, blur: float = 1.2, noise: float = 3.0,
          quality: int = 85, out_scale: float = 0.8) -> np.ndarray:
    """Rough camera simulation: perspective, lens blur, uneven lighting, gamma, sensor noise, JPEG."""
    rng = np.random.default_rng(seed)
    h, w = img.shape[:2]
    src = np.float32([[0, 0], [w, 0], [w, h], [0, h]])
    jit = rng.uniform(-tilt, tilt, (4, 2)) * np.float32([w, h])
    dst = (src + jit + np.float32([w * 0.1, h * 0.1])).astype(np.float32)
    H = cv2.getPerspectiveTransform(src, dst)
    out_size = (int(w * 1.2), int(h * 1.2))
    warped = cv2.warpPerspective(img.astype(np.float32), H, out_size, borderValue=(40, 40, 45))
    warped = cv2.GaussianBlur(warped, (0, 0), blur)
    yy, xx = np.mgrid[0:out_size[1], 0:out_size[0]].astype(np.float32)
    light = 0.82 + 0.25 * (xx / out_size[0]) * (1 - 0.4 * yy / out_size[1])
    warped = warped * light[..., None]
    warped = 255.0 * (np.clip(warped, 0, 255) / 255.0) ** 1.12
    warped += rng.normal(0, noise, warped.shape)
    out = resize(np.clip(warped, 0, 255).astype(np.uint8), out_scale)
    return jpeg(out, quality)
