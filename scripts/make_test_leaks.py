"""Turns the newest `simulate-open` output into realistic leak files for testing the tracer.

    python -m sanket simulate-open --as bob
    python scripts/make_test_leaks.py
    python -m sanket trace --leak demo/leaks/<name>_screenshot.jpg

Writes <name>_screenshot.jpg, <name>_crop.jpg and <name>_photo_sim.jpg into demo/leaks.
For the real thing, photograph the viewer with a phone and trace that photo.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cv2  # noqa: E402

from sanket import attacks as A  # noqa: E402


def main():
    leaks = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "demo" / "leaks"
    runs = sorted((p for p in leaks.iterdir() if p.is_dir() and (p / "page1.png").exists()),
                  key=lambda p: p.stat().st_mtime)
    if not runs:
        sys.exit("No simulate-open output found. Run:  python -m sanket simulate-open --as bob")
    run = runs[-1]
    who = run.name.split("_")[0]
    page = cv2.cvtColor(cv2.imread(str(run / "page1.png")), cv2.COLOR_BGR2RGB)
    outs = {
        f"{who}_screenshot.jpg": A.screenshot(page, 0.62, 80),
        f"{who}_crop.jpg": A.jpeg(A.crop(page, 0.3, 1), 85),
        f"{who}_photo_sim.jpg": A.photo(page, 3),
    }
    for name, img in outs.items():
        cv2.imwrite(str(leaks / name), cv2.cvtColor(img, cv2.COLOR_RGB2BGR))
        print(f"wrote {leaks / name}")


if __name__ == "__main__":
    main()
