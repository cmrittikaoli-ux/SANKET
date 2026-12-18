"""Render PDF pages to pixels (in memory) and add the visible banner.

The banner is IDENTICAL for every recipient, so all copies stay visually
identical; only the invisible watermark differs.
"""
from __future__ import annotations

import cv2
import numpy as np
import pymupdf

DPI = 150
BANNER = "CONFIDENTIAL - every copy of this document is traceable"
_LOW, _HIGH = 6.0, 249.0   # tone range; leaves headroom so the watermark never clips


def render_pdf(pdf_bytes: bytes, dpi: int = DPI) -> list[np.ndarray]:
    """Returns RGB uint8 arrays, one per page. Nothing is written to disk."""
    out = []
    with pymupdf.open(stream=pdf_bytes, filetype="pdf") as doc:
        for page in doc:
            pix = page.get_pixmap(dpi=dpi, alpha=False, colorspace=pymupdf.csRGB)
            arr = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3).copy()
            out.append(arr)
    return out


def add_banner(rgb: np.ndarray) -> np.ndarray:
    img = rgb.copy()
    h, w = img.shape[:2]
    scale = w / 1600.0
    for y in (int(28 * scale) + 8, h - int(14 * scale) - 6):
        (tw, th), _ = cv2.getTextSize(BANNER, cv2.FONT_HERSHEY_SIMPLEX, 0.6 * scale, 1)
        x = (w - tw) // 2
        cv2.putText(img, BANNER, (x, y), cv2.FONT_HERSHEY_SIMPLEX, 0.6 * scale, (150, 40, 40),
                    max(1, int(round(1.4 * scale))), cv2.LINE_AA)
    return img


def base_pages(pdf_bytes: bytes, dpi: int = DPI) -> list[np.ndarray]:
    """What every recipient sees before the invisible layer: banner + tone mapping (float32 RGB)."""
    pages = []
    for rgb in render_pdf(pdf_bytes, dpi):
        img = add_banner(rgb).astype(np.float32)
        pages.append(_LOW + img * ((_HIGH - _LOW) / 255.0))
    return pages
