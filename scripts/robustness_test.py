"""MEASURES how well the watermark survives common leak transformations.

    python scripts/robustness_test.py --trials 5

Every trial uses a fresh random document id and session code. Results are
written to reports/robustness.md and .csv. These numbers are real measurements,
but on SIMULATED transformations; test real phone photos separately and report
them separately.
"""
from __future__ import annotations

import argparse
import csv
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import numpy as np  # noqa: E402

from sanket import attacks as A  # noqa: E402
from sanket import render, watermark  # noqa: E402
from sanket.samples import make_sample_pdf  # noqa: E402

SUITE = [
    ("Screenshot, 100% zoom, PNG", lambda m, s: A.screenshot(m, 1.0)),
    ("Screenshot, 62% zoom, PNG", lambda m, s: A.screenshot(m, 0.62)),
    ("Screenshot, 62% zoom, JPEG q75", lambda m, s: A.screenshot(m, 0.62, 75)),
    ("Screenshot, 45% zoom, JPEG q60", lambda m, s: A.screenshot(m, 0.45, 60)),
    ("Messaging-app style: 1280 px, JPEG q70", lambda m, s: A.jpeg(A.resize(m, 1280 / max(m.shape[:2])), 70)),
    ("Greyscale screenshot, JPEG q80", lambda m, s: A.jpeg(np.repeat(
        (A.screenshot(m, 0.62) @ np.array([0.299, 0.587, 0.114]))[..., None], 3, 2).astype(np.uint8), 80)),
    ("Crop: 25% of the page", lambda m, s: A.crop(m, 0.25, s)),
    ("Crop: 10% of the page, JPEG q80", lambda m, s: A.jpeg(A.crop(m, 0.10, s), 80)),
    ("Simulated phone photo (mild)", lambda m, s: A.photo(m, s)),
    ("Simulated phone photo (hard: tilt, blur, noise, q75)", lambda m, s: A.photo(m, s, 0.1, 1.8, 5, 75, 0.6)),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--out", default=str(ROOT / "demo" / "reports"))
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    pdf_path = Path(tempfile.mkdtemp()) / "sample.pdf"
    make_sample_pdf(str(pdf_path))
    base = render.base_pages(pdf_path.read_bytes())
    rows = []
    t0 = time.time()
    for name, fn in SUITE:
        ok, zs, times = 0, [], []
        for t in range(args.trials):
            doc_id, tag = os.urandom(16).hex(), os.urandom(8)
            marked = watermark.embed(base[0], doc_id, 0, tag)
            leak = fn(marked, t)
            ts = time.time()
            ex = watermark.extract(leak, base, doc_id)
            times.append(time.time() - ts)
            if ex and ex.tag == tag:
                ok += 1
                zs.append(ex.mean_abs_z)
        rows.append({"transformation": name, "recovered": ok, "trials": args.trials,
                     "rate": ok / args.trials, "mean_z": float(np.mean(zs)) if zs else 0.0,
                     "seconds": float(np.mean(times))})
        print(f"{name:55s} {ok}/{args.trials}  mean |z| {rows[-1]['mean_z']:.1f}", flush=True)

    # false positives: unmarked pages must never decode to a code
    fp = 0
    for t in range(args.trials):
        clean = A.screenshot(np.clip(np.rint(base[0]), 0, 255).astype(np.uint8), 0.62, 75)
        ex = watermark.extract(clean, base, os.urandom(16).hex())
        fp += int(bool(ex and ex.tag))
    print(f"{'Unmarked page (false decodes)':55s} {fp}/{args.trials}")

    ref = np.clip(np.rint(base[0]), 0, 255)
    d = watermark.embed(base[0], "x" * 32, 0, b"\x00" * 8).astype(float) - ref
    lum = d @ np.array([0.299, 0.587, 0.114])
    psnr = 10 * np.log10(255 ** 2 / np.mean(lum ** 2))

    with open(out / "robustness.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    lines = ["# Watermark robustness (measured)", "",
             f"Trials per row: {args.trials}. Each trial: new random document id and 64-bit session code. "
             "Transformations are simulated in software (see sanket/attacks.py).", "",
             "| Leak transformation | Code recovered | Mean bit reliability (z) | Extract time (s) |",
             "|---|---|---|---|"]
    lines += [f"| {r['transformation']} | {r['recovered']}/{r['trials']} | {r['mean_z']:.1f} | {r['seconds']:.1f} |"
              for r in rows]
    lines += ["", f"False decodes on unmarked pages: {fp}/{args.trials}", "",
              f"Brightness change caused by the watermark: PSNR {psnr:.1f} dB (luminance), "
              f"max {np.abs(lum).max():.1f} grey levels.", "",
              f"Total run time {time.time() - t0:.0f} s on {sys.platform}."]
    (out / "robustness.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nWritten {out / 'robustness.md'}")


if __name__ == "__main__":
    main()
